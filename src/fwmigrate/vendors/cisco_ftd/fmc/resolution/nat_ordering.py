"""Cisco FMC NAT 3-section ordering and Auto NAT automatic sorting resolution."""

from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
from typing import Any

from ...model import CiscoFTDAutoNATRule, CiscoFTDConfig, CiscoFTDManualNATRule
from .device_scope import DeviceScopeResolution


@dataclass(frozen=True)
class OrderedNATRuleEntry:
    """Single NAT rule entry with explicit section and evaluation order."""

    rule_id: str | None
    rule_name: str | None
    section: str  # "BEFORE_AUTO" | "AUTO" | "AFTER_AUTO" | "UNCLASSIFIED"
    rule_kind: str  # "manual" | "auto"
    nat_type: str | None
    evaluation_order: int | None
    observed_collection_order: int | None
    enabled: bool | None
    original_network_value: str | None = None


@dataclass(frozen=True)
class ResolvedNATPolicyOrder:
    """Resolved 3-section NAT ordering for a single NAT policy."""

    policy_id: str | None
    policy_name: str | None
    section_1_before_auto: tuple[OrderedNATRuleEntry, ...] = ()
    section_2_auto: tuple[OrderedNATRuleEntry, ...] = ()
    section_3_after_auto: tuple[OrderedNATRuleEntry, ...] = ()
    unclassified_manual_rules: tuple[OrderedNATRuleEntry, ...] = ()
    auto_order_status: str = "resolved"  # "resolved" | "unknown"
    unknown_reasons: tuple[str, ...] = ()
    applicable_device_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class NATOrderingResolution:
    """NAT ordering resolution across all NAT policies."""

    policies: dict[str, ResolvedNATPolicyOrder] = field(default_factory=dict)


def _resolve_network_value(raw: Any, addr_value_by_id: dict[str, str], addr_value_by_name: dict[str, str]) -> str | None:
    if isinstance(raw, str) and raw:
        return addr_value_by_name.get(raw, raw)
    if isinstance(raw, dict):
        if raw.get("value"):
            return str(raw["value"])
        if raw.get("id") and str(raw["id"]) in addr_value_by_id:
            return addr_value_by_id[str(raw["id"])]
        if raw.get("name") and str(raw["name"]) in addr_value_by_name:
            return addr_value_by_name[str(raw["name"])]
    return None


def _auto_nat_sort_key(
    rule: CiscoFTDAutoNATRule,
    resolved_value: str | None,
) -> tuple[int, int, int, int, str, int] | None:
    """Return Cisco Auto NAT sort key: Static before Dynamic, largest prefixlen (smallest subnet) first, lowest IP, name."""
    if not resolved_value:
        return None
    try:
        if "-" in resolved_value and "/" not in resolved_value:
            start_s, end_s = (part.strip() for part in resolved_value.split("-", 1))
            start_ip = ipaddress.ip_address(start_s)
            end_ip = ipaddress.ip_address(end_s)
            if start_ip.version != end_ip.version:
                return None
            size = int(end_ip) - int(start_ip) + 1
            if size <= 0:
                return None
            ip_int = int(start_ip)
            version = start_ip.version
        else:
            net = ipaddress.ip_network(resolved_value, strict=False)
            size = int(net.num_addresses)
            ip_int = int(net.network_address)
            version = net.version
    except ValueError:
        return None

    nat_type = str(rule.nat_type or "").strip().casefold()
    if nat_type == "static":
        type_rank = 0
    elif nat_type in {"dynamic", "dynamic_pat", "pat"}:
        type_rank = 1
    else:
        return None

    name_key = str(rule.name or rule.source_id or "")
    col_order = rule.observed_collection_order if isinstance(rule.observed_collection_order, int) else 10**9
    return (type_rank, size, version, ip_int, name_key, col_order)


def _manual_sort_key(rule: CiscoFTDManualNATRule) -> tuple[int, int]:
    pos = rule.position if isinstance(rule.position, int) else 10**9
    col = rule.observed_collection_order if isinstance(rule.observed_collection_order, int) else 10**9
    return (pos, col)


def resolve_nat_ordering(
    config: CiscoFTDConfig,
    device_scope: DeviceScopeResolution | None = None,
) -> NATOrderingResolution:
    """Resolve Cisco 3-section NAT ordering and Auto NAT automatic sorting."""
    addr_value_by_id = {
        a.source_id: str(a.value)
        for a in config.network_addresses
        if a.source_id and a.value is not None
    }
    addr_value_by_name = {
        a.name: str(a.value)
        for a in config.network_addresses
        if a.name and a.value is not None
    }

    devices_by_nat: dict[str, list[str]] = {}
    if device_scope is not None:
        for dev_id, view in device_scope.devices.items():
            for pid in view.applicable_nat_policy_ids:
                devices_by_nat.setdefault(pid, []).append(dev_id)

    resolved: dict[str, ResolvedNATPolicyOrder] = {}
    for idx, policy in enumerate(config.nat_policies, 1):
        pid = policy.source_id or f"nat:{idx}"
        before_rules = sorted(policy.manual_rules_before_auto or (), key=_manual_sort_key)
        after_rules = sorted(policy.manual_rules_after_auto or (), key=_manual_sort_key)
        unclassified_rules = list(policy.unclassified_manual_rules or ())
        auto_rules = list(policy.auto_rules or ())

        order_counter = 1
        before_entries: list[OrderedNATRuleEntry] = []
        for rule in before_rules:
            before_entries.append(
                OrderedNATRuleEntry(
                    rule_id=rule.source_id,
                    rule_name=rule.name,
                    section="BEFORE_AUTO",
                    rule_kind="manual",
                    nat_type=rule.nat_type,
                    evaluation_order=order_counter,
                    observed_collection_order=rule.observed_collection_order,
                    enabled=rule.enabled,
                )
            )
            order_counter += 1

        auto_unknown_reasons: list[str] = []
        sortable_auto: list[tuple[tuple[int, int, int, int, str, int], CiscoFTDAutoNATRule, str]] = []
        for rule in auto_rules:
            val = _resolve_network_value(rule.original_network, addr_value_by_id, addr_value_by_name)
            key = _auto_nat_sort_key(rule, val)
            if key is None:
                auto_unknown_reasons.append(f"unresolvable_auto_nat_sort_key:{rule.source_id or rule.name or 'unknown'}")
            else:
                sortable_auto.append((key, rule, val or ""))

        auto_entries: list[OrderedNATRuleEntry] = []
        if auto_unknown_reasons:
            auto_status = "unknown"
            for rule in auto_rules:
                val = _resolve_network_value(rule.original_network, addr_value_by_id, addr_value_by_name)
                auto_entries.append(
                    OrderedNATRuleEntry(
                        rule_id=rule.source_id,
                        rule_name=rule.name,
                        section="AUTO",
                        rule_kind="auto",
                        nat_type=rule.nat_type,
                        evaluation_order=None,
                        observed_collection_order=rule.observed_collection_order,
                        enabled=rule.enabled,
                        original_network_value=val,
                    )
                )
        else:
            auto_status = "resolved"
            sortable_auto.sort(key=lambda item: item[0])
            for _, rule, val in sortable_auto:
                auto_entries.append(
                    OrderedNATRuleEntry(
                        rule_id=rule.source_id,
                        rule_name=rule.name,
                        section="AUTO",
                        rule_kind="auto",
                        nat_type=rule.nat_type,
                        evaluation_order=order_counter,
                        observed_collection_order=rule.observed_collection_order,
                        enabled=rule.enabled,
                        original_network_value=val,
                    )
                )
                order_counter += 1

        after_entries: list[OrderedNATRuleEntry] = []
        for rule in after_rules:
            after_entries.append(
                OrderedNATRuleEntry(
                    rule_id=rule.source_id,
                    rule_name=rule.name,
                    section="AFTER_AUTO",
                    rule_kind="manual",
                    nat_type=rule.nat_type,
                    evaluation_order=order_counter if auto_status == "resolved" else None,
                    observed_collection_order=rule.observed_collection_order,
                    enabled=rule.enabled,
                )
            )
            order_counter += 1

        unclassified_entries = tuple(
            OrderedNATRuleEntry(
                rule_id=rule.source_id,
                rule_name=rule.name,
                section="UNCLASSIFIED",
                rule_kind="manual",
                nat_type=rule.nat_type,
                evaluation_order=None,
                observed_collection_order=rule.observed_collection_order,
                enabled=rule.enabled,
            )
            for rule in unclassified_rules
        )

        resolved[pid] = ResolvedNATPolicyOrder(
            policy_id=policy.source_id,
            policy_name=policy.name,
            section_1_before_auto=tuple(before_entries),
            section_2_auto=tuple(auto_entries),
            section_3_after_auto=tuple(after_entries),
            unclassified_manual_rules=unclassified_entries,
            auto_order_status=auto_status,
            unknown_reasons=tuple(auto_unknown_reasons),
            applicable_device_ids=tuple(sorted(devices_by_nat.get(pid, ()))),
        )

    return NATOrderingResolution(policies=resolved)
