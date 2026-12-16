"""Recursive Access Control Policy inheritance resolution for Cisco FMC."""

from __future__ import annotations

from dataclasses import dataclass, field

from ...model import CiscoFTDAccessControlPolicy, CiscoFTDAccessControlRule, CiscoFTDConfig
from .device_scope import DeviceScopeResolution


@dataclass(frozen=True)
class EffectiveACPRuleEntry:
    """Single rule entry in an effective ACP evaluation sequence."""

    rule_id: str | None
    rule_name: str | None
    source_policy_id: str | None
    source_policy_name: str | None
    origin: str  # "local" | "inherited"
    section: str  # "mandatory" | "default" | "unknown"
    configured_position: int | None
    effective_order: int
    action: str | None
    enabled: bool | None


@dataclass(frozen=True)
class ResolvedACPInheritance:
    """Configured vs. effective rule ordering and default action for an ACP."""

    policy_id: str | None
    policy_name: str | None
    parent_chain: tuple[str, ...] = ()
    effective_rules: tuple[EffectiveACPRuleEntry, ...] = ()
    effective_order_status: str = "resolved"  # "resolved" | "unknown"
    unknown_reasons: tuple[str, ...] = ()
    effective_default_action: str | None = None
    default_action_source_policy_id: str | None = None
    applicable_device_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class ACPInheritanceResolution:
    """Inheritance resolution across all Access Control Policies."""

    policies: dict[str, ResolvedACPInheritance] = field(default_factory=dict)


def _rule_section_kind(rule: CiscoFTDAccessControlRule) -> str:
    section = str(rule.section or "").strip().casefold()
    if section == "mandatory":
        return "mandatory"
    if section in {"default", "standard", ""}:
        return "default"
    return "default"


def _sorted_local_rules(policy: CiscoFTDAccessControlPolicy) -> tuple[list[CiscoFTDAccessControlRule], list[CiscoFTDAccessControlRule]]:
    rules = list(policy.rules or ())
    mandatory: list[CiscoFTDAccessControlRule] = []
    default: list[CiscoFTDAccessControlRule] = []
    for rule in rules:
        if _rule_section_kind(rule) == "mandatory":
            mandatory.append(rule)
        else:
            default.append(rule)

    def sort_key(r: CiscoFTDAccessControlRule) -> tuple[int, int]:
        pos = r.position if isinstance(r.position, int) else 10**9
        col = r.collection_order if isinstance(r.collection_order, int) else 10**9
        return (pos, col)

    mandatory.sort(key=sort_key)
    default.sort(key=sort_key)
    return mandatory, default


def _default_action_for(
    policy: CiscoFTDAccessControlPolicy,
    default_actions_by_policy: dict[str, str],
) -> str | None:
    if policy.source_id and policy.source_id in default_actions_by_policy:
        return default_actions_by_policy[policy.source_id]
    if policy.default_action is not None:
        return policy.default_action.name or policy.default_action.source_type or policy.default_action.source_id
    raw_da = (policy.raw_extra or {}).get("defaultAction")
    if isinstance(raw_da, dict) and raw_da.get("action"):
        return str(raw_da["action"])
    return None


def resolve_acp_inheritance(
    config: CiscoFTDConfig,
    device_scope: DeviceScopeResolution | None = None,
) -> ACPInheritanceResolution:
    """Reconstruct effective ACP rule order and default actions recursively."""
    acp_by_id: dict[str, CiscoFTDAccessControlPolicy] = {
        p.source_id: p for p in config.access_control_policies if p.source_id
    }
    parent_by_policy: dict[str, str] = {}
    for inh in config.access_policy_inheritance_settings:
        if inh.policy_id and inh.base_policy and inh.base_policy.source_id:
            parent_by_policy[inh.policy_id] = inh.base_policy.source_id
    for policy in config.access_control_policies:
        if policy.source_id and policy.source_id not in parent_by_policy:
            if policy.base_policy and policy.base_policy.source_id:
                parent_by_policy[policy.source_id] = policy.base_policy.source_id

    default_actions_by_policy: dict[str, str] = {}
    for da in config.access_control_default_actions:
        if da.policy_id and da.action:
            default_actions_by_policy[da.policy_id] = da.action

    devices_by_acp: dict[str, list[str]] = {}
    if device_scope is not None:
        for dev_id, view in device_scope.devices.items():
            for pid in view.applicable_access_policy_ids:
                devices_by_acp.setdefault(pid, []).append(dev_id)

    resolved: dict[str, ResolvedACPInheritance] = {}

    for idx, policy in enumerate(config.access_control_policies, 1):
        pid = policy.source_id or f"acp:{idx}"
        unknown_reasons: list[str] = []

        # Walk ancestor chain [self, parent, grandparent, ...] with cycle detection
        chain: list[CiscoFTDAccessControlPolicy] = [policy]
        seen: set[str] = {pid}
        curr_id = pid
        while curr_id in parent_by_policy:
            parent_id = parent_by_policy[curr_id]
            if parent_id in seen:
                unknown_reasons.append("inheritance_cycle")
                break
            parent_policy = acp_by_id.get(parent_id)
            if parent_policy is None:
                unknown_reasons.append(f"missing_parent_policy:{parent_id}")
                break
            seen.add(parent_id)
            chain.append(parent_policy)
            curr_id = parent_id

        if policy.inherit is True and pid not in parent_by_policy:
            unknown_reasons.append("inherit_enabled_missing_parent")

        for ancestor in chain:
            if ancestor.rules is None:
                unknown_reasons.append(f"missing_rules:{ancestor.source_id or ancestor.name}")

        if unknown_reasons:
            resolved[pid] = ResolvedACPInheritance(
                policy_id=policy.source_id,
                policy_name=policy.name,
                parent_chain=tuple(p.source_id for p in chain[1:] if p.source_id),
                effective_rules=(),
                effective_order_status="unknown",
                unknown_reasons=tuple(unknown_reasons),
                effective_default_action=_default_action_for(policy, default_actions_by_policy),
                default_action_source_policy_id=policy.source_id,
                applicable_device_ids=tuple(sorted(devices_by_acp.get(pid, ()))),
            )
            continue

        # Effective evaluation order:
        # 1. Ancestor mandatory rules (root -> immediate parent)
        # 2. Child mandatory rules
        # 3. Child default-section rules
        # 4. Ancestor default-section rules (immediate parent -> root)
        ordered_pairs: list[tuple[CiscoFTDAccessControlPolicy, CiscoFTDAccessControlRule, str]] = []
        seen_rule_ids: set[str] = set()

        def _append_unique(owner: CiscoFTDAccessControlPolicy, rules: list[CiscoFTDAccessControlRule], origin: str):
            for rule in rules:
                if rule.source_id and rule.source_id in seen_rule_ids:
                    continue
                if rule.source_id:
                    seen_rule_ids.add(rule.source_id)
                ordered_pairs.append((owner, rule, origin))

        ancestors_top_down = list(reversed(chain[1:]))
        for anc in ancestors_top_down:
            anc_mand, _ = _sorted_local_rules(anc)
            _append_unique(anc, anc_mand, "inherited")

        child_mand, child_def = _sorted_local_rules(policy)
        _append_unique(policy, child_mand, "local")
        _append_unique(policy, child_def, "local")

        for anc in chain[1:]:
            _, anc_def = _sorted_local_rules(anc)
            _append_unique(anc, anc_def, "inherited")

        effective_rules = tuple(
            EffectiveACPRuleEntry(
                rule_id=rule.source_id,
                rule_name=rule.name,
                source_policy_id=owner.source_id,
                source_policy_name=owner.name,
                origin=origin,
                section=_rule_section_kind(rule),
                configured_position=rule.position,
                effective_order=order_idx,
                action=rule.action,
                enabled=rule.enabled,
            )
            for order_idx, (owner, rule, origin) in enumerate(ordered_pairs, 1)
        )

        eff_da: str | None = None
        da_source_id: str | None = None
        for candidate in chain:
            da_val = _default_action_for(candidate, default_actions_by_policy)
            if da_val is not None:
                eff_da = da_val
                da_source_id = candidate.source_id
                break

        resolved[pid] = ResolvedACPInheritance(
            policy_id=policy.source_id,
            policy_name=policy.name,
            parent_chain=tuple(p.source_id for p in chain[1:] if p.source_id),
            effective_rules=effective_rules,
            effective_order_status="resolved",
            unknown_reasons=(),
            effective_default_action=eff_da,
            default_action_source_policy_id=da_source_id,
            applicable_device_ids=tuple(sorted(devices_by_acp.get(pid, ()))),
        )

    return ACPInheritanceResolution(policies=resolved)
