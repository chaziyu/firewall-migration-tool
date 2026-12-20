"""Cisco ASA NAT (Section 1 / 2 / 3) to FortiOS 7.4.6 Central NAT / VIP / IP Pool Planner."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from ipaddress import ip_address
from typing import Any

from ..models import MigrationDecision, PlannedItem, PlanningStatus, TargetAction, ValidationStatus, stable_id
from ..options import ASAFGMigrationOptions
from ..semantics.address_space import AddressSpace
from ..semantics.nat_overlap import NATMatchDomain, detect_nat_conflicts
from ..semantics.traffic_match import PortRange
from ..target.snapshot import canonical_semantic_fingerprint
from .naming import DeterministicNamingRegistry
from .objects import ObjectPlanResult
from .services import ASA_NAMED_PORTS, ServicePlanResult
from .source_scope import ScopedASAConfig
from .topology import InterfaceBinding, TopologyPlanResult


@dataclass
class NATPlanResult:
    items: list[PlannedItem] = field(default_factory=list)
    decisions: list[MigrationDecision] = field(default_factory=list)
    domains: list[NATMatchDomain] = field(default_factory=list)
    vip_records: list[dict[str, Any]] = field(default_factory=list)
    precedence_table: list[dict[str, Any]] = field(default_factory=list)
    nat_divert_info: list[tuple[str, AddressSpace, str]] = field(default_factory=list)


def _resolve_nat_address_operand(
    name: str | None,
    objects: ObjectPlanResult,
    ctx: str | None,
) -> tuple[AddressSpace, str | None, str | None]:
    """Resolve ASA NAT address operand -> (AddressSpace, target_addr_name, error)."""
    if not name or name.lower() in {"any", "any4"}:
        return AddressSpace.any_v4(), "all", None
    if name.lower() == "any6":
        return AddressSpace.any_v6(), "all", None
    if name.lower() == "interface":
        return AddressSpace.unknown("ipv4", "Interface IP"), None, None

    # Literal IP or CIDR
    try:
        if "/" in name:
            return AddressSpace.from_cidr(name), name, None
        return AddressSpace.from_host(name), name, None
    except ValueError:
        pass

    for kind in ("network_object", "network_group"):
        item = objects.by_source_key.get((ctx, kind, name))
        if item is not None:
            sp = objects.address_spaces.get(item.item_id, AddressSpace.unknown())
            if item.planning_status is not PlanningStatus.SUPPORTED:
                return AddressSpace.unknown(), item.target_name, f"NAT address object '{name}' is blocked/unsupported"
            return sp, item.target_name, None
    return AddressSpace.unknown("unknown", f"Unresolved NAT address '{name}'"), None, f"Unresolved NAT address '{name}'"


def _resolve_nat_port(token: str | None, svc_plan: ServicePlanResult, ctx: str | None) -> tuple[int | None, PortRange | None, str | None]:
    """Resolve ASA NAT service operand (port literal, named port, or service object) -> (proto, PortRange, error)."""
    if not token:
        return None, None, None
    t = token.strip()
    if t.isdigit():
        p = int(t)
        return None, PortRange(p, p), None
    if t.lower() in ASA_NAMED_PORTS:
        p = ASA_NAMED_PORTS[t.lower()]
        return None, PortRange(p, p), None
    svc = svc_plan.by_source_key.get((ctx, "service_object", t))
    if svc is not None:
        terms = svc_plan.terms_by_item.get(svc.item_id, ())
        if len(terms) == 1 and len(terms[0].destination_ports) == 1 and not terms[0].source_ports:
            return terms[0].protocol, terms[0].destination_ports[0], None
        return None, None, f"NAT service object '{t}' is multi-term or includes source ports"
    return None, None, f"Unresolved NAT service operand '{t}'"


def _space_to_single_ip_or_range(sp: AddressSpace) -> tuple[str | None, str | None]:
    if sp.is_unknown or sp.is_empty or len(sp.intervals) != 1:
        return None, None
    lo, hi = sp.intervals[0]
    if sp.family != "ipv4":
        return None, None
    from ipaddress import IPv4Address

    return str(IPv4Address(lo)), str(IPv4Address(hi))


def _resolve_interface_binding(iface_name: str | None, topology: TopologyPlanResult) -> InterfaceBinding | None:
    if not iface_name or iface_name.lower() == "any":
        return None
    return topology.bindings_by_nameif.get(iface_name) or topology.bindings_by_hw.get(iface_name)


def plan_nat(
    scoped: ScopedASAConfig,
    derived: Any,
    naming: DeterministicNamingRegistry,
    objects: ObjectPlanResult,
    services: ServicePlanResult,
    topology: TopologyPlanResult,
    options: ASAFGMigrationOptions,
) -> NATPlanResult:
    """Plan FortiGate Central SNAT, IP Pools, and VIPs from ASA NAT rules."""
    result = NATPlanResult()
    ctx = scoped.scope.selected_context

    derived_nat = getattr(derived, "nat", None)
    nat_rows = [r for r in (getattr(derived_nat, "rules", ()) or ()) if r.source_context == ctx]

    if not nat_rows and scoped.nat_rules:
        # Should not happen with extract_cisco_asa_source, but keep safe fallback
        return result

    # Order rules deterministically by ASA effective_order (Section 1 -> Section 2 -> Section 3)
    ordered_rows = sorted(
        nat_rows,
        key=lambda r: (
            r.effective_order is None,
            r.effective_order if r.effective_order is not None else 10**9,
            r.source_order if r.source_order is not None else 10**9,
            getattr(r.source_rule, "name", ""),
        ),
    )

    snat_seq = 1
    for t_rule in ordered_rows:
        rule = t_rule.source_rule
        rule_name = getattr(rule, "name", "nat_rule")
        base_item_id = stable_id("nat", ctx, rule_name, t_rule.source_order)
        result.precedence_table.append(
            {
                "rule_name": rule_name,
                "section": t_rule.section,
                "effective_order": t_rule.effective_order,
                "ordering_status": t_rule.ordering_status,
                "semantics": t_rule.translation_semantics,
            }
        )

        # 1. Ordering check (fail-closed if undetermined)
        if not t_rule.ordering_inputs.determinable or t_rule.ordering_status != "KNOWN" or t_rule.effective_order is None:
            reason = "; ".join(t_rule.issues) or f"ASA NAT rule '{rule_name}' ordering could not be deterministically proven ({t_rule.ordering_status})."
            blk = PlannedItem(
                item_id=base_item_id,
                family="nat",
                section="firewall central-snat-map",
                source_references=(rule_name,),
                source_context=ctx,
                target_name=None,
                target_vdom=options.target_vdom,
                planning_status=PlanningStatus.BLOCKED if hasattr(PlanningStatus, "BLOCKED") else PlanningStatus.MANUAL_REQUIRED,
                target_action=TargetAction.NONE,
                validation_status=ValidationStatus.BLOCKED,
                decision_codes=("NAT_ORDER_UNDETERMINED",),
                reasons=(reason,),
                source_order=t_rule.source_order,
            )
            result.items.append(blk)
            result.decisions.append(
                MigrationDecision(
                    decision_id=stable_id("dec", "nat-order", base_item_id),
                    code="NAT_ORDER_UNDETERMINED",
                    severity="blocker",
                    source_context=ctx,
                    source_reference=rule_name,
                    affected_items=(base_item_id,),
                    reason=reason,
                    required_action="Resolve NAT section ordering/object sizing before migration.",
                )
            )
            result.domains.append(
                NATMatchDomain(
                    item_id=base_item_id,
                    rule_name=rule_name,
                    section=t_rule.section,
                    effective_order=t_rule.effective_order,
                    source_interface=rule.source_interface,
                    destination_interface=rule.destination_interface,
                    real_source=AddressSpace.unknown("ipv4", reason),
                    mapped_source=AddressSpace.unknown("ipv4", reason),
                    real_destination=AddressSpace.unknown("ipv4", reason),
                    mapped_destination=AddressSpace.unknown("ipv4", reason),
                    nat_kind="unsupported",
                    inactive=bool(rule.inactive),
                )
            )
            continue

        # Legacy ASA NAT 0 ACL exemption or unsupported flags
        if (rule.nat_exemption or rule.dns or rule.net_to_net or rule.raw_options or rule.pat_pool_options
                or rule.extraction_status == "PARSE_ERROR"):
            why = "Legacy NAT 0 ACL exemption" if rule.nat_exemption else "DNS rewrite (`dns`)" if rule.dns else "`net-to-net` translation" if rule.net_to_net else "unparsed or unsupported PAT/translation options"
            reason = f"ASA NAT rule '{rule_name}' uses {why}, which requires manual FortiOS validation."
            blk = PlannedItem(
                item_id=base_item_id,
                family="nat",
                section="firewall central-snat-map",
                source_references=(rule_name,),
                source_context=ctx,
                target_name=None,
                target_vdom=options.target_vdom,
                planning_status=PlanningStatus.MANUAL_REQUIRED,
                target_action=TargetAction.NONE,
                validation_status=ValidationStatus.BLOCKED,
                decision_codes=("UNSUPPORTED_NAT_SEMANTICS",),
                reasons=(reason,),
                source_order=t_rule.effective_order,
            )
            result.items.append(blk)
            result.decisions.append(
                MigrationDecision(
                    decision_id=stable_id("dec", "nat-unsup", base_item_id),
                    code="UNSUPPORTED_NAT_SEMANTICS",
                    severity="blocker",
                    source_context=ctx,
                    source_reference=rule_name,
                    affected_items=(base_item_id,),
                    reason=reason,
                    required_action="Migrate this NAT rule manually after verifying translation equivalence.",
                )
            )
            result.domains.append(
                NATMatchDomain(
                    item_id=base_item_id,
                    rule_name=rule_name,
                    section=t_rule.section,
                    effective_order=t_rule.effective_order,
                    source_interface=rule.source_interface,
                    destination_interface=rule.destination_interface,
                    real_source=AddressSpace.unknown("ipv4", reason),
                    mapped_source=AddressSpace.unknown("ipv4", reason),
                    real_destination=AddressSpace.unknown("ipv4", reason),
                    mapped_destination=AddressSpace.unknown("ipv4", reason),
                    nat_kind="unsupported",
                    inactive=bool(rule.inactive),
                )
            )
            continue

        # Resolve interfaces
        src_if_raw = rule.source_interface
        dst_if_raw = rule.destination_interface
        src_binding = _resolve_interface_binding(src_if_raw, topology)
        dst_binding = _resolve_interface_binding(dst_if_raw, topology)
        if (src_if_raw and src_if_raw.lower() != "any" and src_binding is None) or (
            dst_if_raw and dst_if_raw.lower() != "any" and dst_binding is None
        ):
            reason = f"ASA NAT rule '{rule_name}' references unmapped interface ({src_if_raw}, {dst_if_raw})."
            blk = PlannedItem(
                item_id=base_item_id,
                family="nat",
                section="firewall central-snat-map",
                source_references=(rule_name,),
                source_context=ctx,
                target_name=None,
                target_vdom=options.target_vdom,
                planning_status=PlanningStatus.MANUAL_REQUIRED,
                target_action=TargetAction.NONE,
                validation_status=ValidationStatus.BLOCKED,
                decision_codes=("MISSING_INTERFACE_MAPPING",),
                reasons=(reason,),
                source_order=t_rule.effective_order,
            )
            result.items.append(blk)
            continue

        src_if_fg = src_binding.target_interface if src_binding else "any"
        dst_if_fg = dst_binding.target_interface if dst_binding else "any"
        deps_if = tuple(b.item_id for b in (src_binding, dst_binding) if b is not None)

        # Resolve address operands
        real_src_sp, real_src_name, rs_err = _resolve_nat_address_operand(rule.real_source, objects, ctx)
        mapped_src_sp, mapped_src_name, ms_err = _resolve_nat_address_operand(rule.mapped_source, objects, ctx)
        real_dst_sp, real_dst_name, rd_err = _resolve_nat_address_operand(rule.real_destination, objects, ctx)
        mapped_dst_sp, mapped_dst_name, md_err = _resolve_nat_address_operand(rule.mapped_destination, objects, ctx)

        addr_errs = [e for e in (rs_err, ms_err, rd_err, md_err) if e]
        if addr_errs:
            reason = "; ".join(addr_errs)
            blk = PlannedItem(
                item_id=base_item_id,
                family="nat",
                section="firewall central-snat-map",
                source_references=(rule_name,),
                source_context=ctx,
                target_name=None,
                target_vdom=options.target_vdom,
                planning_status=PlanningStatus.UNSUPPORTED,
                target_action=TargetAction.NONE,
                validation_status=ValidationStatus.BLOCKED,
                decision_codes=("UNRESOLVED_REFERENCE",),
                reasons=(reason,),
                source_order=t_rule.effective_order,
            )
            result.items.append(blk)
            result.domains.append(
                NATMatchDomain(
                    item_id=base_item_id,
                    rule_name=rule_name,
                    section=t_rule.section,
                    effective_order=t_rule.effective_order,
                    source_interface=src_if_raw,
                    destination_interface=dst_if_raw,
                    real_source=real_src_sp,
                    mapped_source=mapped_src_sp,
                    real_destination=real_dst_sp,
                    mapped_destination=mapped_dst_sp,
                    nat_kind="unsupported",
                    inactive=bool(rule.inactive),
                )
            )
            continue

        # Detect Twice NAT (combined manual source + destination clauses)
        is_twice_nat = rule.syntax_family == "manual" and rule.destination_mode is not None
        src_is_identity = bool(rule.identity_nat) or (
            rule.real_source is not None and rule.mapped_source is not None and real_src_sp == mapped_src_sp and not real_src_sp.is_unknown
        )
        dst_is_identity = (
            rule.real_destination is not None
            and rule.mapped_destination is not None
            and real_dst_sp == mapped_dst_sp
            and not real_dst_sp.is_unknown
        )

        # Record NAT divert impact when route-lookup is absent or destination changes
        if (rule.destination_mode == "static" or (rule.source_mode == "static" and not src_is_identity)) and not rule.route_lookup:
            result.nat_divert_info.append((rule_name, real_dst_sp if rule.destination_mode == "static" else real_src_sp, "nat_divert"))

        # Check Twice NAT representability
        if is_twice_nat:
            if getattr(rule, "service_operand_1", None) or getattr(rule, "service_operand_2", None):
                reason = f"Twice NAT '{rule_name}' includes complex service operands; blocked by fail-closed policy."
                blk = PlannedItem(
                    item_id=base_item_id,
                    family="nat",
                    section="firewall central-snat-map",
                    source_references=(rule_name,),
                    source_context=ctx,
                    target_name=None,
                    target_vdom=options.target_vdom,
                    planning_status=PlanningStatus.MANUAL_REQUIRED,
                    target_action=TargetAction.NONE,
                    validation_status=ValidationStatus.BLOCKED,
                    decision_codes=("UNSUPPORTED_NAT_SEMANTICS",),
                    reasons=(reason,),
                    source_order=t_rule.effective_order,
                )
                result.items.append(blk)
                result.decisions.append(
                    MigrationDecision(
                        decision_id=stable_id("dec", "twice-svc", base_item_id),
                        code="UNSUPPORTED_NAT_SEMANTICS",
                        severity="blocker",
                        source_context=ctx,
                        source_reference=rule_name,
                        affected_items=(base_item_id,),
                        reason=reason,
                        required_action="Manually split or re-express Twice NAT service translation.",
                    )
                )
                result.domains.append(
                    NATMatchDomain(
                        item_id=base_item_id,
                        rule_name=rule_name,
                        section=t_rule.section,
                        effective_order=t_rule.effective_order,
                        source_interface=src_if_raw,
                        destination_interface=dst_if_raw,
                        real_source=real_src_sp,
                        mapped_source=mapped_src_sp,
                        real_destination=real_dst_sp,
                        mapped_destination=mapped_dst_sp,
                        nat_kind="unsupported",
                        inactive=bool(rule.inactive),
                    )
                )
                continue

            if not src_is_identity and not dst_is_identity:
                reason = (
                    f"Twice NAT '{rule_name}' translates both source and destination simultaneously; "
                    "coupled two-stage VIP+SNAT equivalence cannot be guaranteed by default."
                )
                blk = PlannedItem(
                    item_id=base_item_id,
                    family="nat",
                    section="firewall central-snat-map",
                    source_references=(rule_name,),
                    source_context=ctx,
                    target_name=None,
                    target_vdom=options.target_vdom,
                    planning_status=PlanningStatus.MANUAL_REQUIRED,
                    target_action=TargetAction.NONE,
                    validation_status=ValidationStatus.BLOCKED,
                    decision_codes=("UNSUPPORTED_NAT_SEMANTICS",),
                    reasons=(reason,),
                    source_order=t_rule.effective_order,
                )
                result.items.append(blk)
                result.decisions.append(
                    MigrationDecision(
                        decision_id=stable_id("dec", "twice-both", base_item_id),
                        code="UNSUPPORTED_NAT_SEMANTICS",
                        severity="blocker",
                        source_context=ctx,
                        source_reference=rule_name,
                        affected_items=(base_item_id,),
                        reason=reason,
                        required_action="Verify coupled SNAT+DNAT match semantics manually before deployment.",
                    )
                )
                result.domains.append(
                    NATMatchDomain(
                        item_id=base_item_id,
                        rule_name=rule_name,
                        section=t_rule.section,
                        effective_order=t_rule.effective_order,
                        source_interface=src_if_raw,
                        destination_interface=dst_if_raw,
                        real_source=real_src_sp,
                        mapped_source=mapped_src_sp,
                        real_destination=real_dst_sp,
                        mapped_destination=mapped_dst_sp,
                        nat_kind="unsupported",
                        inactive=bool(rule.inactive),
                    )
                )
                continue

            # Identity + Identity Twice NAT -> Central SNAT nat disable (if no destination translation or NAT divert ambiguity)
            if src_is_identity and dst_is_identity:
                if not rule.route_lookup and (not real_dst_name or not real_src_name):
                    reason = f"Identity Twice NAT '{rule_name}' requires verifiable source/destination addresses."
                    blk = PlannedItem(
                        item_id=base_item_id,
                        family="central_snat",
                        section="firewall central-snat-map",
                        source_references=(rule_name,),
                        source_context=ctx,
                        target_name=None,
                        target_vdom=options.target_vdom,
                        planning_status=PlanningStatus.MANUAL_REQUIRED,
                        target_action=TargetAction.NONE,
                        validation_status=ValidationStatus.BLOCKED,
                        decision_codes=("UNSUPPORTED_NAT_SEMANTICS",),
                        reasons=(reason,),
                        source_order=t_rule.effective_order,
                    )
                    result.items.append(blk)
                    continue
                snat_id_str = str(snat_seq)
                snat_seq += 1
                settings: list[tuple[str, tuple[str, ...]]] = [
                    ("srcintf", (src_if_fg,)),
                    ("dstintf", (dst_if_fg,)),
                    ("orig-addr", (real_src_name or "all",)),
                    ("dst-addr", (real_dst_name or "all",)),
                    ("nat", ("disable",)),
                ]
                if rule.inactive:
                    settings.append(("status", ("disable",)))
                item = PlannedItem(
                    item_id=base_item_id,
                    family="central_snat",
                    section="firewall central-snat-map",
                    source_references=(rule_name,),
                    source_context=ctx,
                    target_name=snat_id_str,
                    target_vdom=options.target_vdom,
                    settings=tuple(settings),
                    planning_status=PlanningStatus.SUPPORTED,
                    target_action=TargetAction.CREATE,
                    validation_status=ValidationStatus.VERIFIED,
                    dependencies=deps_if,
                    source_order=t_rule.effective_order,
                    metadata=(("nat_kind", "identity"), ("effective_order", t_rule.effective_order)),
                )
                result.items.append(item)
                result.domains.append(
                    NATMatchDomain(
                        item_id=base_item_id,
                        rule_name=rule_name,
                        section=t_rule.section,
                        effective_order=t_rule.effective_order,
                        source_interface=src_if_raw,
                        destination_interface=dst_if_raw,
                        real_source=real_src_sp,
                        mapped_source=mapped_src_sp,
                        real_destination=real_dst_sp,
                        mapped_destination=mapped_dst_sp,
                        nat_kind="identity",
                        inactive=bool(rule.inactive),
                        route_lookup=bool(rule.route_lookup),
                    )
                )
                continue

        # A) Identity NAT (SNAT scope)
        if src_is_identity and (not is_twice_nat or dst_is_identity):
            snat_id_str = str(snat_seq)
            snat_seq += 1
            settings = [
                ("srcintf", (src_if_fg,)),
                ("dstintf", (dst_if_fg,)),
                ("orig-addr", (real_src_name or "all",)),
                ("dst-addr", (real_dst_name or "all",)),
                ("nat", ("disable",)),
            ]
            if rule.inactive:
                settings.append(("status", ("disable",)))
            item = PlannedItem(
                item_id=base_item_id,
                family="central_snat",
                section="firewall central-snat-map",
                source_references=(rule_name,),
                source_context=ctx,
                target_name=snat_id_str,
                target_vdom=options.target_vdom,
                settings=tuple(settings),
                planning_status=PlanningStatus.SUPPORTED,
                target_action=TargetAction.CREATE,
                validation_status=ValidationStatus.VERIFIED,
                dependencies=deps_if,
                source_order=t_rule.effective_order,
                metadata=(("nat_kind", "identity"), ("effective_order", t_rule.effective_order)),
            )
            result.items.append(item)
            result.domains.append(
                NATMatchDomain(
                    item_id=base_item_id,
                    rule_name=rule_name,
                    section=t_rule.section,
                    effective_order=t_rule.effective_order,
                    source_interface=src_if_raw,
                    destination_interface=dst_if_raw,
                    real_source=real_src_sp,
                    mapped_source=mapped_src_sp,
                    real_destination=real_dst_sp,
                    mapped_destination=mapped_dst_sp,
                    nat_kind="identity",
                    inactive=bool(rule.inactive),
                    route_lookup=bool(rule.route_lookup),
                )
            )
            continue

        # B) Dynamic PAT (Interface PAT or Pool PAT) & Dynamic NAT without PAT
        if rule.source_mode == "dynamic":
            if rule.mapped_source_mode == "interface":
                snat_id_str = str(snat_seq)
                snat_seq += 1
                settings = [
                    ("srcintf", (src_if_fg,)),
                    ("dstintf", (dst_if_fg,)),
                    ("orig-addr", (real_src_name or "all",)),
                    ("dst-addr", (real_dst_name or "all",)),
                    ("nat", ("enable",)),
                ]
                if rule.inactive:
                    settings.append(("status", ("disable",)))
                item = PlannedItem(
                    item_id=base_item_id,
                    family="central_snat",
                    section="firewall central-snat-map",
                    source_references=(rule_name,),
                    source_context=ctx,
                    target_name=snat_id_str,
                    target_vdom=options.target_vdom,
                    settings=tuple(settings),
                    planning_status=PlanningStatus.SUPPORTED,
                    target_action=TargetAction.CREATE,
                    validation_status=ValidationStatus.VERIFIED,
                    dependencies=deps_if,
                    source_order=t_rule.effective_order,
                    metadata=(("nat_kind", "interface_pat"), ("effective_order", t_rule.effective_order)),
                )
                result.items.append(item)
                result.domains.append(
                    NATMatchDomain(
                        item_id=base_item_id,
                        rule_name=rule_name,
                        section=t_rule.section,
                        effective_order=t_rule.effective_order,
                        source_interface=src_if_raw,
                        destination_interface=dst_if_raw,
                        real_source=real_src_sp,
                        mapped_source=mapped_src_sp,
                        real_destination=real_dst_sp,
                        mapped_destination=mapped_dst_sp,
                        nat_kind="interface_pat",
                        inactive=bool(rule.inactive),
                    )
                )
                continue

            # Pool-based PAT vs Dynamic NAT without PAT
            is_pat_pool = bool(rule.pat_pool)
            start_ip, end_ip = _space_to_single_ip_or_range(mapped_src_sp)
            if not is_pat_pool:
                # Dynamic NAT without PAT: must NOT silently convert to overload pool!
                reason = (
                    f"ASA rule '{rule_name}' is Dynamic NAT without PAT (non-overload); "
                    "pool capacity exhaustion, per-IP allocation, and fallback semantics require manual verification."
                )
                blk = PlannedItem(
                    item_id=base_item_id,
                    family="nat",
                    section="firewall ippool",
                    source_references=(rule_name,),
                    source_context=ctx,
                    target_name=None,
                    target_vdom=options.target_vdom,
                    planning_status=PlanningStatus.MANUAL_REQUIRED,
                    target_action=TargetAction.NONE,
                    validation_status=ValidationStatus.BLOCKED,
                    decision_codes=("UNSUPPORTED_NAT_SEMANTICS",),
                    reasons=(reason,),
                    source_order=t_rule.effective_order,
                )
                result.items.append(blk)
                result.decisions.append(
                    MigrationDecision(
                        decision_id=stable_id("dec", "dyn-nat-nopat", base_item_id),
                        code="UNSUPPORTED_NAT_SEMANTICS",
                        severity="blocker",
                        source_context=ctx,
                        source_reference=rule_name,
                        affected_items=(base_item_id,),
                        reason=reason,
                        required_action="Confirm FortiOS one-to-one ippool behavior or convert explicitly to PAT.",
                    )
                )
                result.domains.append(
                    NATMatchDomain(
                        item_id=base_item_id,
                        rule_name=rule_name,
                        section=t_rule.section,
                        effective_order=t_rule.effective_order,
                        source_interface=src_if_raw,
                        destination_interface=dst_if_raw,
                        real_source=real_src_sp,
                        mapped_source=mapped_src_sp,
                        real_destination=real_dst_sp,
                        mapped_destination=mapped_dst_sp,
                        nat_kind="dynamic_nat",
                        inactive=bool(rule.inactive),
                    )
                )
                continue

            if not start_ip or not end_ip:
                reason = f"PAT pool '{rule.pat_pool}' cannot be represented as a contiguous IPv4 range."
                blk = PlannedItem(
                    item_id=base_item_id,
                    family="nat",
                    section="firewall ippool",
                    source_references=(rule_name,),
                    source_context=ctx,
                    target_name=None,
                    target_vdom=options.target_vdom,
                    planning_status=PlanningStatus.MANUAL_REQUIRED,
                    target_action=TargetAction.NONE,
                    validation_status=ValidationStatus.BLOCKED,
                    decision_codes=("UNSUPPORTED_NAT_SEMANTICS",),
                    reasons=(reason,),
                    source_order=t_rule.effective_order,
                )
                result.items.append(blk)
                continue

            pool_settings: tuple[tuple[str, tuple[str, ...]], ...] = (
                ("type", ("overload",)),
                ("startip", (start_ip,)),
                ("endip", (end_ip,)),
            )
            if rule.no_proxy_arp:
                pool_settings = (*pool_settings, ("arp-reply", ("disable",)))
            pool_fp = canonical_semantic_fingerprint("firewall ippool", dict(pool_settings))
            pool_alloc = naming.allocate(
                source_context=ctx,
                source_kind="ippool",
                raw_name=f"POOL_{rule.pat_pool or rule_name}",
                object_type="ippool",
                semantic_fingerprint=pool_fp,
            )
            pool_item_id = stable_id("ippool", ctx, rule_name, t_rule.effective_order)
            pool_item = PlannedItem(
                item_id=pool_item_id,
                family="ippool",
                section="firewall ippool",
                source_references=(rule_name, str(rule.pat_pool)),
                source_context=ctx,
                target_name=pool_alloc.target_name,
                target_vdom=options.target_vdom,
                settings=pool_settings,
                planning_status=PlanningStatus.SUPPORTED,
                target_action=TargetAction.CREATE,
                validation_status=ValidationStatus.CONFLICT if pool_alloc.target_conflict else ValidationStatus.VERIFIED,
                source_order=t_rule.effective_order,
            )
            result.items.append(pool_item)

            snat_id_str = str(snat_seq)
            snat_seq += 1
            snat_settings: list[tuple[str, tuple[str, ...]]] = [
                ("srcintf", (src_if_fg,)),
                ("dstintf", (dst_if_fg,)),
                ("orig-addr", (real_src_name or "all",)),
                ("dst-addr", (real_dst_name or "all",)),
                ("nat", ("enable",)),
                ("nat-ippool", (pool_alloc.target_name,)),
            ]
            if rule.inactive:
                snat_settings.append(("status", ("disable",)))
            snat_item = PlannedItem(
                item_id=base_item_id,
                family="central_snat",
                section="firewall central-snat-map",
                source_references=(rule_name,),
                source_context=ctx,
                target_name=snat_id_str,
                target_vdom=options.target_vdom,
                settings=tuple(snat_settings),
                planning_status=PlanningStatus.SUPPORTED,
                target_action=TargetAction.CREATE,
                validation_status=ValidationStatus.VERIFIED,
                dependencies=(*deps_if, pool_item_id),
                source_order=t_rule.effective_order,
                metadata=(("nat_kind", "pool_pat"), ("effective_order", t_rule.effective_order)),
            )
            result.items.append(snat_item)
            result.domains.append(
                NATMatchDomain(
                    item_id=base_item_id,
                    rule_name=rule_name,
                    section=t_rule.section,
                    effective_order=t_rule.effective_order,
                    source_interface=src_if_raw,
                    destination_interface=dst_if_raw,
                    real_source=real_src_sp,
                    mapped_source=mapped_src_sp,
                    real_destination=real_dst_sp,
                    mapped_destination=mapped_dst_sp,
                    nat_kind="pool_pat",
                    inactive=bool(rule.inactive),
                )
            )
            continue

        # C) Static NAT & Static PAT (Object Static or Destination Static)
        is_obj_static = rule.syntax_family == "object" and rule.source_mode == "static"
        is_dst_static = rule.destination_mode == "static"
        if is_obj_static or is_dst_static:
            ext_sp = mapped_src_sp if is_obj_static else mapped_dst_sp
            real_sp = real_src_sp if is_obj_static else real_dst_sp
            ext_start, ext_end = _space_to_single_ip_or_range(ext_sp)
            real_start, real_end = _space_to_single_ip_or_range(real_sp)
            if not ext_start or not real_start or (ext_start != ext_end and (int(ip_address(ext_end)) - int(ip_address(ext_start))) != (int(ip_address(real_end)) - int(ip_address(real_start)))):
                reason = f"Static NAT '{rule_name}' requires matching 1:1 IPv4 host or equal-size range mapping."
                blk = PlannedItem(
                    item_id=base_item_id,
                    family="vip",
                    section="firewall vip",
                    source_references=(rule_name,),
                    source_context=ctx,
                    target_name=None,
                    target_vdom=options.target_vdom,
                    planning_status=PlanningStatus.MANUAL_REQUIRED,
                    target_action=TargetAction.NONE,
                    validation_status=ValidationStatus.BLOCKED,
                    decision_codes=("UNSUPPORTED_NAT_SEMANTICS",),
                    reasons=(reason,),
                    source_order=t_rule.effective_order,
                )
                result.items.append(blk)
                continue

            extip_str = ext_start if ext_start == ext_end else f"{ext_start}-{ext_end}"
            mappedip_str = real_start if real_start == real_end else f"{real_start}-{real_end}"

            # Check Static PAT strictly via service constraint presence (including 443 -> 443!)
            has_service_constraint = bool(rule.original_service or rule.translated_service or rule.service_protocol)
            proto_num: int | None = None
            orig_pr: PortRange | None = None
            trans_pr: PortRange | None = None

            vip_settings: list[tuple[str, tuple[str, ...]]] = [
                ("type", ("static-nat",)),
                ("extintf", (dst_if_fg if is_obj_static else src_if_fg,)),
                ("extip", (extip_str,)),
                ("mappedip", (mappedip_str,)),
            ]
            if rule.no_proxy_arp:
                vip_settings.append(("arp-reply", ("disable",)))

            if has_service_constraint:
                proto_str = (rule.service_protocol or "tcp").lower()
                if proto_str not in {"tcp", "udp", "sctp"}:
                    reason = f"Static PAT '{rule_name}' protocol '{proto_str}' is unsupported for FortiOS VIP portforward."
                    blk = PlannedItem(
                        item_id=base_item_id,
                        family="vip",
                        section="firewall vip",
                        source_references=(rule_name,),
                        source_context=ctx,
                        target_name=None,
                        target_vdom=options.target_vdom,
                        planning_status=PlanningStatus.MANUAL_REQUIRED,
                        target_action=TargetAction.NONE,
                        validation_status=ValidationStatus.BLOCKED,
                        decision_codes=("UNSUPPORTED_NAT_SEMANTICS",),
                        reasons=(reason,),
                        source_order=t_rule.effective_order,
                    )
                    result.items.append(blk)
                    continue
                proto_num = 6 if proto_str == "tcp" else 17 if proto_str == "udp" else 132
                _, orig_pr, o_err = _resolve_nat_port(rule.original_service, services, ctx)
                _, trans_pr, t_err = _resolve_nat_port(rule.translated_service, services, ctx)
                if o_err or t_err or orig_pr is None or trans_pr is None:
                    reason = o_err or t_err or f"Static PAT '{rule_name}' missing valid port operands."
                    blk = PlannedItem(
                        item_id=base_item_id,
                        family="vip",
                        section="firewall vip",
                        source_references=(rule_name,),
                        source_context=ctx,
                        target_name=None,
                        target_vdom=options.target_vdom,
                        planning_status=PlanningStatus.MANUAL_REQUIRED,
                        target_action=TargetAction.NONE,
                        validation_status=ValidationStatus.BLOCKED,
                        decision_codes=("UNSUPPORTED_NAT_SEMANTICS",),
                        reasons=(reason,),
                        source_order=t_rule.effective_order,
                    )
                    result.items.append(blk)
                    continue

                extport_str = str(trans_pr.start) if trans_pr.start == trans_pr.end else f"{trans_pr.start}-{trans_pr.end}"
                mappedport_str = str(orig_pr.start) if orig_pr.start == orig_pr.end else f"{orig_pr.start}-{orig_pr.end}"
                vip_settings.extend(
                    (
                        ("portforward", ("enable",)),
                        ("protocol", (proto_str,)),
                        ("extport", (extport_str,)),
                        ("mappedport", (mappedport_str,)),
                    )
                )

            if rule.inactive:
                vip_settings.append(("status", ("disable",)))

            vip_fp = canonical_semantic_fingerprint("firewall vip", dict(vip_settings))
            vip_alloc = naming.allocate(
                source_context=ctx,
                source_kind="vip",
                raw_name=f"VIP_{rule.owning_object or rule_name}_{ext_start}",
                object_type="vip",
                semantic_fingerprint=vip_fp,
            )
            vip_item = PlannedItem(
                item_id=base_item_id,
                family="vip",
                section="firewall vip",
                source_references=(rule_name,),
                source_context=ctx,
                target_name=vip_alloc.target_name,
                target_vdom=options.target_vdom,
                settings=tuple(vip_settings),
                planning_status=PlanningStatus.SUPPORTED,
                target_action=TargetAction.CREATE,
                validation_status=ValidationStatus.CONFLICT if vip_alloc.target_conflict else ValidationStatus.VERIFIED,
                dependencies=deps_if,
                source_order=t_rule.effective_order,
                metadata=(
                    ("nat_kind", "static_pat" if has_service_constraint else "static_nat"),
                    ("extip", extip_str),
                    ("mappedip", mappedip_str),
                    ("unidirectional", bool(rule.unidirectional)),
                ),
            )
            result.items.append(vip_item)
            result.vip_records.append(
                {
                    "item_id": base_item_id,
                    "vip_name": vip_alloc.target_name,
                    "rule_name": rule_name,
                    "real_space": real_sp,
                    "mapped_space": ext_sp,
                    "source_filter": real_src_sp if is_twice_nat else AddressSpace.any_v4(),
                    "has_service_constraint": has_service_constraint,
                    "protocol": proto_num,
                    "real_port": orig_pr,
                    "mapped_port": trans_pr,
                    "unidirectional": bool(rule.unidirectional),
                    "extintf": dst_if_fg if is_obj_static else src_if_fg,
                }
            )
            result.domains.append(
                NATMatchDomain(
                    item_id=base_item_id,
                    rule_name=rule_name,
                    section=t_rule.section,
                    effective_order=t_rule.effective_order,
                    source_interface=src_if_raw,
                    destination_interface=dst_if_raw,
                    real_source=real_src_sp,
                    mapped_source=ext_sp,
                    real_destination=real_dst_sp,
                    mapped_destination=mapped_dst_sp,
                    protocol=proto_num,
                    original_port=orig_pr,
                    translated_port=trans_pr,
                    nat_kind="static_pat" if has_service_constraint else "static_nat",
                    inactive=bool(rule.inactive),
                    unidirectional=bool(rule.unidirectional),
                    no_proxy_arp=bool(rule.no_proxy_arp),
                    route_lookup=bool(rule.route_lookup),
                )
            )
            # Only generate outbound Central SNAT symmetry if ASA object static NAT is bidirectional (not unidirectional and not static PAT / DNAT-only)
            if is_obj_static and not rule.unidirectional and not has_service_constraint and ext_start == ext_end:
                pool_item_id = stable_id("ippool", ctx, "static", rule_name, ext_start)
                pool_settings = (("type", ("one-to-one",)), ("startip", (ext_start,)), ("endip", (ext_start,)))
                if rule.no_proxy_arp or rule.inactive:
                    pool_settings = (*pool_settings, ("arp-reply", ("disable",)))
                pool_fp = canonical_semantic_fingerprint("firewall ippool", dict(pool_settings))
                pool_alloc = naming.allocate(
                    source_context=ctx,
                    source_kind="static_ippool",
                    raw_name=f"SNAT_{rule.owning_object or rule_name}_{ext_start}",
                    object_type="ippool",
                    semantic_fingerprint=pool_fp,
                )
                result.items.append(
                    PlannedItem(
                        item_id=pool_item_id,
                        family="ippool",
                        section="firewall ippool",
                        source_references=(rule_name,),
                        source_context=ctx,
                        target_name=pool_alloc.target_name,
                        target_vdom=options.target_vdom,
                        settings=pool_settings,
                        planning_status=PlanningStatus.SUPPORTED,
                        target_action=TargetAction.CREATE,
                        validation_status=ValidationStatus.VERIFIED,
                        source_order=t_rule.effective_order,
                    )
                )
                snat_id_str = str(snat_seq)
                snat_seq += 1
                snat_item_id = stable_id("snat", ctx, "static_sym", rule_name)
                result.items.append(
                    PlannedItem(
                        item_id=snat_item_id,
                        family="central_snat",
                        section="firewall central-snat-map",
                        source_references=(rule_name,),
                        source_context=ctx,
                        target_name=snat_id_str,
                        target_vdom=options.target_vdom,
                        settings=(
                            ("srcintf", (src_if_fg,)),
                            ("dstintf", (dst_if_fg,)),
                            ("orig-addr", (real_src_name or "all",)),
                            ("dst-addr", ("all",)),
                            ("nat", ("enable",)),
                            ("nat-ippool", (pool_alloc.target_name,)),
                            *( (("status", ("disable",)),) if rule.inactive else () ),
                        ),
                        planning_status=PlanningStatus.SUPPORTED,
                        target_action=TargetAction.CREATE,
                        validation_status=ValidationStatus.VERIFIED,
                        dependencies=(*deps_if, pool_item_id, base_item_id),
                        source_order=t_rule.effective_order,
                        metadata=(("nat_kind", "static_snat_symmetry"), ("effective_order", t_rule.effective_order)),
                    )
                )

    # Run NAT overlap & conflict detection
    items_by_id = {it.item_id: it for it in result.items}
    sem_deps, conflicts = detect_nat_conflicts(result.domains, items_by_id)
    if sem_deps or conflicts:
        conflict_map: dict[str, list[tuple[str, str]]] = {}
        for iid, code, reason in conflicts:
            conflict_map.setdefault(iid, []).append((code, reason))
        updated_items: list[PlannedItem] = []
        for it in result.items:
            new_sem = tuple(dict.fromkeys((*it.semantic_dependencies, *sem_deps.get(it.item_id, ()))))
            c_list = conflict_map.get(it.item_id, [])
            if c_list:
                codes = tuple(dict.fromkeys((*it.decision_codes, *(c[0] for c in c_list))))
                reasons = tuple(dict.fromkeys((*it.reasons, *(c[1] for c in c_list))))
                it = replace(
                    it,
                    validation_status=ValidationStatus.CONFLICT,
                    semantic_dependencies=new_sem,
                    decision_codes=codes,
                    reasons=reasons,
                )
                for code, reason in c_list:
                    result.decisions.append(
                        MigrationDecision(
                            decision_id=stable_id("dec", code, it.item_id),
                            code=code,
                            severity="blocker",
                            source_context=ctx,
                            source_reference=",".join(it.source_references),
                            affected_items=(it.item_id,),
                            reason=reason,
                            required_action="Resolve overlapping NAT rules or VIP/IP-pool public IP conflict.",
                        )
                    )
            elif new_sem != it.semantic_dependencies:
                it = replace(it, semantic_dependencies=new_sem)
            updated_items.append(it)
        result.items = updated_items

    return result
