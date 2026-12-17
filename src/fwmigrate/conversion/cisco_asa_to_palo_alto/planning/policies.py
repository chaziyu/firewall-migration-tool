"""Cisco ASA Ingress & Global ACLs -> PAN-OS 11.1 Security Policies with Pre-NAT Address / Post-NAT Zone Reconciliation."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from ipaddress import IPv4Address
from typing import Any

from ..models import MigrationDecision, PlannedItem, PlanningStatus, TargetAction, ValidationStatus, stable_id
from ..options import ASAPAMigrationOptions
from ..semantics.address_space import TriState
from ..semantics.egress_zone_proof import EgressZoneStatus, prove_egress_zones
from ..semantics.policy_overlap import PolicyMatchRecord, compute_acl_semantic_dependencies
from ..semantics.traffic_match import TrafficMatch
from .naming import DeterministicNamingRegistry
from .nat import NATPlanResult
from .objects import ObjectPlanResult, ensure_inline_address, resolve_endpoint_to_pan
from .routes import RoutePlanResult
from .schedules import SchedulePlanResult
from .services import ServicePlanResult, resolve_acl_service_to_pan
from .source_scope import ScopedASAConfig
from .topology import PANInterfaceBinding, TopologyPlanResult
from .vpn import VPNPlanResult


@dataclass
class PolicyPlanResult:
    items: list[PlannedItem] = field(default_factory=list)
    decisions: list[MigrationDecision] = field(default_factory=list)
    egress_proofs: list[dict[str, Any]] = field(default_factory=list)
    match_records: list[PolicyMatchRecord] = field(default_factory=list)
    reconciliation_notes: list[str] = field(default_factory=list)


def _classify_acls(scoped: ScopedASAConfig) -> tuple[dict[str, list[Any]], list[str], dict[str, str]]:
    roles: dict[str, str] = {}
    ingress_bindings: dict[str, list[Any]] = {}
    global_acls: list[str] = []
    for cm in scoped.crypto_maps:
        if getattr(cm, "acl_name", None):
            roles[cm.acl_name] = "crypto_acl"
    for gp in scoped.group_policies:
        if getattr(gp, "vpn_filter_acl", None):
            roles[gp.vpn_filter_acl] = "vpn_filter"
    for b in scoped.acl_bindings:
        d = (getattr(b, "direction", None) or "").lower()
        if getattr(b, "control_plane", False):
            roles[b.acl_name] = "management_acl"
        elif d == "global":
            roles[b.acl_name] = "global_acl"
            if b.acl_name not in global_acls:
                global_acls.append(b.acl_name)
        elif d == "out":
            roles[b.acl_name] = "egress_interface_acl"
        elif d == "in":
            roles[b.acl_name] = "ingress_interface_acl"
            ingress_bindings.setdefault(b.acl_name, []).append(b)
    return ingress_bindings, sorted(global_acls), roles


def _sorted_aces(scoped: ScopedASAConfig, acl_name: str) -> list[Any]:
    return sorted(
        [r for r in scoped.access_rules if r.acl_name == acl_name],
        key=lambda r: (r.source_order or 10**9, r.source_line_number or 10**9, r.id),
    )


def _plan_ace_item(
    *,
    ace: Any,
    acl_name: str,
    ace_ref: str,
    match_scope: str,
    src_if_name: str,
    src_b: PANInterfaceBinding | None,
    raw_rule_name: str,
    rule_order: int,
    ctx: str | None,
    scope_blockers: list[tuple[str, str]],
    naming: DeterministicNamingRegistry,
    objects: ObjectPlanResult,
    services: ServicePlanResult,
    schedules: SchedulePlanResult,
    topology: TopologyPlanResult,
    routes: RoutePlanResult,
    nat: NATPlanResult,
    nat_items_by_id: dict[str, PlannedItem],
    vpn: VPNPlanResult,
    options: ASAPAMigrationOptions,
    egress_overrides: dict[str, tuple[str, ...]],
    result: PolicyPlanResult,
) -> None:
    iid = stable_id("pan_sec", ctx, src_if_name, acl_name, ace.id)
    rname = naming.allocate(
        source_context=ctx,
        source_kind="security_rule",
        raw_name=raw_rule_name,
        object_type="security_rule",
    ).target_name

    block_reasons: list[str] = []
    codes: list[str] = []
    deps: list[str] = []
    sem_deps: list[str] = []

    if src_b is None:
        block_reasons.append(f"Ingress interface '{src_if_name}' has no PAN-OS zone/interface mapping.")
        codes.append("MISSING_INTERFACE_MAPPING")
    else:
        deps.append(src_b.item_id)
        if src_b.target_zone in topology.zone_security_collapse_blocked:
            block_reasons.append(f"Source zone '{src_b.target_zone}' collapses multiple ASA security levels.")
            codes.append("POLICY_MATCH_EXPANSION")
        if src_b.management_only:
            block_reasons.append(f"Interface '{src_if_name}' is ASA management-only.")
            codes.append("UNSUPPORTED_SOURCE_FEATURE")

    for sc_code, sc_msg in scope_blockers:
        block_reasons.append(sc_msg)
        codes.append(sc_code)

    action_raw = (getattr(ace, "action", None) or "").lower()
    pan_action = "allow" if action_raw == "permit" else "deny" if action_raw == "deny" else ""
    if not pan_action:
        block_reasons.append(f"Unsupported ACE action '{action_raw}'")
        codes.append("UNSUPPORTED_SOURCE_FEATURE")

    src_name, src_dep, src_sp, src_fam, src_err = resolve_endpoint_to_pan(
        getattr(ace, "source_endpoint", None), objects, naming, ctx=ctx, target_vsys=options.target_vsys
    )
    if src_dep:
        deps.append(src_dep)
    if src_err:
        block_reasons.append(src_err)
        codes.append("UNRESOLVED_REFERENCE")

    dst_name, dst_dep, dst_sp, dst_fam, dst_err = resolve_endpoint_to_pan(
        getattr(ace, "destination_endpoint", None), objects, naming, ctx=ctx, target_vsys=options.target_vsys
    )
    if dst_dep:
        deps.append(dst_dep)
    if dst_err:
        block_reasons.append(dst_err)
        codes.append("UNRESOLVED_REFERENCE")

    apps, svcs, svc_dep, svc_terms, svc_err = resolve_acl_service_to_pan(
        ace, services, naming, ctx=ctx, target_vsys=options.target_vsys
    )
    if svc_dep:
        deps.append(svc_dep)
    if svc_err:
        block_reasons.append(svc_err)
        codes.append("UNSUPPORTED_SOURCE_FEATURE")

    sched_name: str | None = None
    sched_unk = False
    if getattr(ace, "time_range", None):
        tr_it = schedules.by_source_name.get(ace.time_range)
        if tr_it is None or tr_it.planning_status is not PlanningStatus.SUPPORTED or not tr_it.target_name:
            block_reasons.append(f"Time-range '{ace.time_range}' unresolved or unsupported; cannot substitute unbounded.")
            codes.append("UNSUPPORTED_SOURCE_FEATURE")
            sched_unk = True
        else:
            deps.append(tr_it.item_id)
            sched_name = tr_it.target_name

    # Egress Zone Proof (against real destination IP)
    eff_fam = "ipv6" if "ipv6" in {src_fam, dst_fam} else "ipv4"
    override = egress_overrides.get(ace_ref) or egress_overrides.get(f"{acl_name}:{ace.id}") or egress_overrides.get(ace.id) or ()
    proof = prove_egress_zones(
        destination_space=dst_sp,
        address_family=eff_fam,
        topology=topology,
        routes=routes,
        vpn_spaces=tuple(vpn.vpn_spaces),
        allow_default_route=options.allow_default_route_egress,
        explicit_override=override,
    )
    result.egress_proofs.append({"item_id": iid, "ace": ace_ref, **proof.to_dict()})
    if proof.status in {EgressZoneStatus.UNREACHABLE, EgressZoneStatus.AMBIGUOUS, EgressZoneStatus.DYNAMIC_ROUTE_UNKNOWN}:
        block_reasons.append(f"Egress zone proof failed ({proof.status.value}): {proof.decision_reason}")
        codes.append("MISSING_EGRESS_PROOF")

    # Pre-NAT Address / Post-NAT Zone Reconciliation via TranslationIndex
    final_dst_names: list[str] = [dst_name] if dst_name else []
    final_to_zones: list[str] = list(proof.target_zones)
    final_svcs: list[str] = list(svcs)

    reconciled_dnat = None
    for t_entry in nat.translation_index:
        if t_entry.inactive:
            continue
        nat_item = nat_items_by_id.get(t_entry.item_id)
        if nat_item is not None and (
            nat_item.planning_status is not PlanningStatus.SUPPORTED
            or nat_item.validation_status in {ValidationStatus.BLOCKED, ValidationStatus.CONFLICT, ValidationStatus.DEPENDENCY_BLOCKED, ValidationStatus.SEMANTIC_BLOCKED}
        ):
            # Unknown blocked entries deliberately use any zones and unknown spaces.
            if ((src_b is None or t_entry.ingress_zone in {"any", src_b.target_zone})
                    and dst_sp.overlaps(t_entry.translated_destination) is not TriState.FALSE
                    and src_sp.overlaps(t_entry.original_source) is not TriState.FALSE):
                sem_deps.append(t_entry.item_id)
            continue

        if t_entry.direction == "inbound_dnat" and src_b is not None:
            if t_entry.ingress_zone != src_b.target_zone and dst_sp.overlaps(t_entry.translated_destination) is TriState.TRUE:
                # Traffic entering on non-ext zone (e.g., inside) targeting a NATed host without route-lookup -> NAT divert ambiguity
                block_reasons.append(f"Policy '{ace_ref}' overlaps NAT rule '{t_entry.rule_name}' real IP on non-external zone (NAT divert ambiguity).")
                codes.append("MISSING_EGRESS_PROOF")
                continue

        if t_entry.direction == "inbound_dnat" and src_b is not None and (t_entry.ingress_zone == src_b.target_zone or t_entry.ingress_zone == "any"):
            if dst_sp.overlaps(t_entry.translated_destination) is TriState.TRUE:
                if src_sp.overlaps(t_entry.original_source) is TriState.FALSE:
                    continue
                if (dst_sp.is_subset_of(t_entry.translated_destination) is not TriState.TRUE
                        or t_entry.translated_destination.is_subset_of(dst_sp) is not TriState.TRUE
                        or src_sp.is_subset_of(t_entry.original_source) is not TriState.TRUE
                        or reconciled_dnat is not None):
                    block_reasons.append(f"Policy '{ace_ref}' overlaps a partial or multiple DNAT match; split the original policy before conversion.")
                    codes.append("POLICY_MATCH_EXPANSION")
                    continue
                if t_entry.nat_kind == "static_pat":
                    # Only one exact destination-port match can be rewritten without
                    # discarding other ports or broadening source-port restrictions.
                    exact_service = (len(svc_terms) == 1
                        and svc_terms[0].protocol == t_entry.translated_service_proto
                        and not svc_terms[0].source_ports
                        and len(svc_terms[0].destination_ports) == 1
                        and svc_terms[0].destination_ports[0] == t_entry.translated_service_port)
                    if not exact_service:
                        block_reasons.append(f"Policy '{ace_ref}' overlaps a static PAT without one exact post-NAT service; split direct and translated traffic.")
                        codes.append("POLICY_MATCH_EXPANSION")
                        continue
                reconciled_dnat = t_entry.item_id
                sem_deps.append(t_entry.item_id)
                # ASA ACE matched real (post-DNAT) IP; PAN-OS Security Policy MUST match Pre-NAT external IP + Post-NAT zone!
                if not t_entry.original_destination.is_unknown and t_entry.original_destination.intervals:
                    ext_ip = str(IPv4Address(t_entry.original_destination.intervals[0][0]))
                    ext_alloc = naming.allocate_inline(
                        source_context=ctx, prefix="nat_ext", canonical_value=f"host_{ext_ip}",
                        object_type="address", semantic_fingerprint=("address", (("ip-netmask", f"{ext_ip}/32"),)),
                    )
                    ext_id = stable_id("pan_addr", ctx, "nat_ext", ext_alloc.target_name)
                    deps.append(ext_id)
                    # Replace real server address with Pre-NAT external address for translated access
                    final_dst_names = [ext_alloc.target_name]
                    if t_entry.post_nat_destination_zone != "any" and t_entry.post_nat_destination_zone not in final_to_zones:
                        final_to_zones = [t_entry.post_nat_destination_zone]
                    # For Static PAT (e.g. Public:8443 -> Real:443), PAN-OS security policy matches Pre-NAT destination port 8443!
                    if t_entry.nat_kind == "static_pat" and t_entry.original_service_port is not None and t_entry.translated_service_port is not None:
                        if any(
                            st.protocol == t_entry.translated_service_proto
                            and any(dp.overlaps(t_entry.translated_service_port) for dp in st.destination_ports)
                            for st in svc_terms
                        ):
                            pstr = "tcp" if t_entry.original_service_proto == 6 else "udp"
                            pre_port = t_entry.original_service_port.start
                            svc_alloc = naming.allocate_inline(
                                source_context=ctx, prefix="nat_svc", canonical_value=f"{pstr}_{pre_port}",
                                object_type="service", semantic_fingerprint=("service", (("port", str(pre_port)), ("protocol", pstr))),
                            )
                            svc_id = stable_id("pan_svc", ctx, "nat_svc", svc_alloc.target_name)
                            deps.append(svc_id)
                            final_svcs = [svc_alloc.target_name]
                    result.reconciliation_notes.append(
                        f"PAN-OS Security Rule '{rname}' reconciled to Pre-NAT destination {ext_alloc.target_name} (service={final_svcs}) and Post-NAT zone {final_to_zones} per '{t_entry.rule_name}'."
                    )

    # Link VPN blocks if destination overlaps VPN tunnel domain
    for vpn_id, vpn_sp in vpn.vpn_item_ids_by_space:
        if dst_sp.overlaps(vpn_sp) is not TriState.FALSE or src_sp.overlaps(vpn_sp) is not TriState.FALSE:
            sem_deps.append(vpn_id)

    protos = tuple(sorted({t.protocol for t in svc_terms if t.protocol != 0}))
    src_ports = tuple(p for t in svc_terms for p in t.source_ports)
    dst_ports = tuple(p for t in svc_terms for p in t.destination_ports)
    tmatch = TrafficMatch(
        source_context=ctx,
        from_zones=(src_b.target_zone,) if src_b else (),
        to_zones=tuple(final_to_zones),
        from_unknown=src_b is None,
        to_unknown=not final_to_zones,
        address_family=eff_fam,
        source_space=src_sp,
        destination_space=dst_sp,
        protocols=protos,
        protocol_unknown=not svc_terms,
        source_ports=src_ports,
        destination_ports=dst_ports,
        ports_unknown=not svc_terms,
        schedule=sched_name,
        schedule_unknown=sched_unk,
    )
    result.match_records.append(
        PolicyMatchRecord(iid, match_scope, rule_order, pan_action or "deny", bool(getattr(ace, "inactive", False)), tmatch)
    )

    if block_reasons:
        reason = "; ".join(dict.fromkeys(block_reasons))
        code = codes[0] if codes else "MISSING_EGRESS_PROOF"
        it = PlannedItem(
            item_id=iid, family="security_rule", section="security-rule", source_references=(ace_ref,),
            source_context=ctx, target_name=rname, target_vsys=options.target_vsys,
            planning_status=PlanningStatus.MANUAL_REQUIRED if code in {"MISSING_EGRESS_PROOF", "MISSING_INTERFACE_MAPPING"} else PlanningStatus.UNSUPPORTED,
            target_action=TargetAction.NONE, validation_status=ValidationStatus.BLOCKED,
            dependencies=tuple(dict.fromkeys(deps)), semantic_dependencies=tuple(dict.fromkeys(sem_deps)),
            decision_codes=tuple(dict.fromkeys(codes)), reasons=(reason,), source_order=rule_order,
        )
        result.items.append(it)
        result.decisions.append(
            MigrationDecision(
                decision_id=stable_id("dec", "pan-pol-blk", iid), code=code, severity="blocker",
                source_context=ctx, source_reference=ace_ref, affected_items=(iid,), reason=reason,
                required_action="Resolve egress zone, missing reference, or scope blocker.",
            )
        )
        return

    assert src_b is not None and src_name and final_dst_names and final_to_zones
    bp = ("rulebase", "security", "rules", rname)
    paths: list[tuple[str, ...]] = [
        (*bp, "from", src_b.target_zone),
        *[(*bp, "to", z) for z in final_to_zones],
        (*bp, "source", src_name),
        *[(*bp, "destination", d) for d in final_dst_names],
        *[(*bp, "application", a) for a in apps],
        *[(*bp, "service", s) for s in final_svcs],
        (*bp, "action", pan_action),
    ]
    if sched_name:
        paths.append((*bp, "schedule", sched_name))
    if getattr(ace, "log_enabled", False):
        paths.append((*bp, "log-end", "yes"))
    if getattr(ace, "inactive", False):
        paths.append((*bp, "disabled", "yes"))
    if getattr(ace, "remark", None):
        paths.append((*bp, "description", str(ace.remark)[:255]))

    result.items.append(
        PlannedItem(
            item_id=iid, family="security_rule", section="security-rule", source_references=(ace_ref,),
            source_context=ctx, target_name=rname, target_vsys=options.target_vsys,
            set_paths=tuple(paths),
            canonical_fields=(
                ("from", (src_b.target_zone,)),
                ("to", tuple(final_to_zones)),
                ("source", (src_name,)),
                ("destination", tuple(final_dst_names)),
                ("application", tuple(apps)),
                ("service", tuple(final_svcs)),
                ("action", (pan_action,)),
            ),
            planning_status=PlanningStatus.SUPPORTED, target_action=TargetAction.CREATE,
            validation_status=ValidationStatus.VERIFIED,
            dependencies=tuple(dict.fromkeys(deps)), semantic_dependencies=tuple(dict.fromkeys(sem_deps)),
            source_order=rule_order,
        )
    )


def _plan_implicit_security_level_policies(
    *,
    scoped: ScopedASAConfig,
    ingress_bindings: dict[str, list[Any]],
    has_global_acl: bool,
    scope_blockers: list[tuple[str, str]],
    naming: DeterministicNamingRegistry,
    topology: TopologyPlanResult,
    options: ASAPAMigrationOptions,
    ctx: str | None,
    rule_seq: int,
    result: PolicyPlanResult,
) -> int:
    if has_global_acl:
        return rule_seq

    inbound_ifaces = {
        getattr(b, "interface", "") or ""
        for bindings in ingress_bindings.values()
        for b in bindings
    }
    active_bindings = sorted(
        (b for b in topology.bindings_by_nameif.values() if not b.management_only and not b.is_shutdown),
        key=lambda b: b.source_nameif,
    )
    for src_b in active_bindings:
        if src_b.source_nameif in inbound_ifaces or src_b.source_hardware_name in inbound_ifaces:
            continue
        if src_b.security_level is None:
            continue
        for dst_b in active_bindings:
            if src_b.target_zone == dst_b.target_zone or dst_b.security_level is None:
                continue
            high_to_low = src_b.security_level > dst_b.security_level
            same_sec_allowed = src_b.security_level == dst_b.security_level and scoped.same_security_inter
            if not (high_to_low or same_sec_allowed):
                continue

            ref = f"{src_b.source_nameif}->{dst_b.source_nameif}"
            if not options.generate_implicit_security_level_policies:
                result.decisions.append(
                    MigrationDecision(
                        decision_id=stable_id("dec", "pan-implicit-sl", ctx, src_b.source_nameif, dst_b.source_nameif),
                        code="IMPLICIT_SECURITY_LEVEL_PERMIT",
                        severity="warning",
                        source_context=ctx,
                        source_reference=ref,
                        reason=(
                            f"ASA implicitly permits {src_b.source_nameif} (security-level {src_b.security_level}) -> "
                            f"{dst_b.source_nameif} (security-level {dst_b.security_level}), whereas PAN-OS defaults to interzone deny."
                        ),
                        required_action="Enable generate_implicit_security_level_policies=True or add explicit security policies if required.",
                    )
                )
                continue

            iid = stable_id("pan_sec", ctx, "implicit_sl", src_b.source_nameif, dst_b.source_nameif)
            rname = naming.allocate(
                source_context=ctx,
                source_kind="security_rule",
                raw_name=f"ASA_IMPLICIT_{src_b.source_nameif}_TO_{dst_b.source_nameif}_{rule_seq}",
                object_type="security_rule",
            ).target_name
            rule_order = rule_seq
            rule_seq += 1

            block_reasons: list[str] = [msg for _, msg in scope_blockers]
            codes: list[str] = [code for code, _ in scope_blockers]
            if src_b.target_zone in topology.zone_security_collapse_blocked:
                block_reasons.append(f"Source zone '{src_b.target_zone}' collapses multiple ASA security levels.")
                codes.append("POLICY_MATCH_EXPANSION")
            if dst_b.target_zone in topology.zone_security_collapse_blocked:
                block_reasons.append(f"Destination zone '{dst_b.target_zone}' collapses multiple ASA security levels.")
                codes.append("POLICY_MATCH_EXPANSION")

            if block_reasons:
                reason = "; ".join(dict.fromkeys(block_reasons))
                code = codes[0]
                result.items.append(
                    PlannedItem(
                        item_id=iid, family="security_rule", section="security-rule", source_references=(ref,),
                        source_context=ctx, target_name=rname, target_vsys=options.target_vsys,
                        planning_status=PlanningStatus.MANUAL_REQUIRED, target_action=TargetAction.NONE,
                        validation_status=ValidationStatus.BLOCKED, dependencies=(src_b.item_id, dst_b.item_id),
                        decision_codes=tuple(dict.fromkeys(codes)), reasons=(reason,), source_order=rule_order,
                    )
                )
                result.decisions.append(
                    MigrationDecision(
                        decision_id=stable_id("dec", "pan-implicit-sl-blk", iid),
                        code=code, severity="blocker", source_context=ctx,
                        source_reference=ref, affected_items=(iid,), reason=reason,
                        required_action="Resolve zone collapse or scope blockers.",
                    )
                )
                continue

            bp = ("rulebase", "security", "rules", rname)
            desc = f"ASA implicit security-level permit ({src_b.source_nameif}:{src_b.security_level} -> {dst_b.source_nameif}:{dst_b.security_level})"
            paths = (
                (*bp, "from", src_b.target_zone),
                (*bp, "to", dst_b.target_zone),
                (*bp, "source", "any"),
                (*bp, "destination", "any"),
                (*bp, "application", "any"),
                (*bp, "service", "any"),
                (*bp, "action", "allow"),
                (*bp, "description", desc[:255]),
            )
            result.items.append(
                PlannedItem(
                    item_id=iid, family="security_rule", section="security-rule", source_references=(ref,),
                    source_context=ctx, target_name=rname, target_vsys=options.target_vsys,
                    set_paths=paths,
                    canonical_fields=(
                        ("from", (src_b.target_zone,)),
                        ("to", (dst_b.target_zone,)),
                        ("source", ("any",)),
                        ("destination", ("any",)),
                        ("application", ("any",)),
                        ("service", ("any",)),
                        ("action", ("allow",)),
                    ),
                    planning_status=PlanningStatus.SUPPORTED, target_action=TargetAction.CREATE,
                    validation_status=ValidationStatus.VERIFIED,
                    dependencies=(src_b.item_id, dst_b.item_id), source_order=rule_order,
                )
            )
    return rule_seq


def _plan_sysopt_vpn_bypass_policies(
    *,
    naming: DeterministicNamingRegistry,
    objects: ObjectPlanResult,
    topology: TopologyPlanResult,
    routes: RoutePlanResult,
    vpn: VPNPlanResult,
    options: ASAPAMigrationOptions,
    ctx: str | None,
    rule_seq: int,
    result: PolicyPlanResult,
) -> int:
    if not vpn.sysopt_permit_vpn or not vpn.vpn_selector_intents:
        return rule_seq

    for intent in vpn.vpn_selector_intents:
        tun_id = intent["tun_id"]
        tun_name = intent["tun_name"]
        tun_zone = intent["tun_zone"]
        tun_zone_id = intent["tun_zone_id"]
        vlabel = intent["vlabel"]
        loc_sp = intent["local_space"]
        local_cidrs = intent["local_cidrs"]
        remote_cidrs = intent["remote_cidrs"]

        if intent["has_vpn_filter"]:
            iid = stable_id("pan_sec", ctx, "vpn_filter_blk", vlabel)
            rname = naming.allocate(
                source_context=ctx, source_kind="security_rule",
                raw_name=f"ASA_VPN_FILTER_{tun_name}_{rule_seq}", object_type="security_rule",
            ).target_name
            rule_order = rule_seq
            rule_seq += 1
            msg = f"Tunnel '{vlabel}' uses ASA vpn-filter ACL; translate VPN traffic restrictions into PAN-OS tunnel security rules manually."
            result.items.append(
                PlannedItem(
                    item_id=iid, family="security_rule", section="security-rule", source_references=(vlabel,),
                    source_context=ctx, target_name=rname, target_vsys=options.target_vsys,
                    planning_status=PlanningStatus.MANUAL_REQUIRED, target_action=TargetAction.NONE,
                    validation_status=ValidationStatus.BLOCKED, dependencies=(tun_id, tun_zone_id),
                    decision_codes=("UNSUPPORTED_SOURCE_FEATURE",), reasons=(msg,), source_order=rule_order,
                )
            )
            result.decisions.append(
                MigrationDecision(
                    decision_id=stable_id("dec", "pan-vpn-flt", iid), code="UNSUPPORTED_SOURCE_FEATURE",
                    severity="blocker", source_context=ctx, source_reference=vlabel, affected_items=(iid,),
                    reason=msg, required_action="Author explicit PAN-OS security rules for the ASA vpn-filter ACL.",
                )
            )
            continue

        if loc_sp is None or loc_sp.is_unknown or not local_cidrs or not remote_cidrs:
            iid = stable_id("pan_sec", ctx, "vpn_bypass_blk", vlabel)
            rname = naming.allocate(
                source_context=ctx, source_kind="security_rule",
                raw_name=f"ASA_VPN_{tun_name}_{rule_seq}", object_type="security_rule",
            ).target_name
            rule_order = rule_seq
            rule_seq += 1
            msg = f"Cannot derive local/remote IPv4 selectors for sysopt permit-vpn tunnel '{vlabel}'."
            result.items.append(
                PlannedItem(
                    item_id=iid, family="security_rule", section="security-rule", source_references=(vlabel,),
                    source_context=ctx, target_name=rname, target_vsys=options.target_vsys,
                    planning_status=PlanningStatus.MANUAL_REQUIRED, target_action=TargetAction.NONE,
                    validation_status=ValidationStatus.BLOCKED, dependencies=(tun_id, tun_zone_id),
                    decision_codes=("MISSING_EGRESS_PROOF",), reasons=(msg,), source_order=rule_order,
                )
            )
            result.decisions.append(
                MigrationDecision(
                    decision_id=stable_id("dec", "pan-vpn-loc", iid), code="MISSING_EGRESS_PROOF",
                    severity="blocker", source_context=ctx, source_reference=vlabel, affected_items=(iid,),
                    reason=msg, required_action="Verify VPN crypto ACL selectors and local zone routing.",
                )
            )
            continue

        proof = prove_egress_zones(
            destination_space=loc_sp,
            address_family="ipv4",
            topology=topology,
            routes=routes,
            vpn_spaces=(),
            allow_default_route=options.allow_default_route_egress,
        )
        if proof.status in {EgressZoneStatus.UNREACHABLE, EgressZoneStatus.AMBIGUOUS, EgressZoneStatus.DYNAMIC_ROUTE_UNKNOWN} or not proof.target_zones:
            iid = stable_id("pan_sec", ctx, "vpn_bypass_zone_blk", vlabel)
            rname = naming.allocate(
                source_context=ctx, source_kind="security_rule",
                raw_name=f"ASA_VPN_{tun_name}_{rule_seq}", object_type="security_rule",
            ).target_name
            rule_order = rule_seq
            rule_seq += 1
            msg = f"Cannot prove local zone for VPN tunnel '{vlabel}' ({proof.status.value}): {proof.decision_reason}"
            result.items.append(
                PlannedItem(
                    item_id=iid, family="security_rule", section="security-rule", source_references=(vlabel,),
                    source_context=ctx, target_name=rname, target_vsys=options.target_vsys,
                    planning_status=PlanningStatus.MANUAL_REQUIRED, target_action=TargetAction.NONE,
                    validation_status=ValidationStatus.BLOCKED, dependencies=(tun_id, tun_zone_id),
                    decision_codes=("MISSING_EGRESS_PROOF",), reasons=(msg,), source_order=rule_order,
                )
            )
            result.decisions.append(
                MigrationDecision(
                    decision_id=stable_id("dec", "pan-vpn-locz", iid), code="MISSING_EGRESS_PROOF",
                    severity="blocker", source_context=ctx, source_reference=vlabel, affected_items=(iid,),
                    reason=msg, required_action="Provide static/connected route for local VPN selector.",
                )
            )
            continue

        local_items: list[PlannedItem] = []
        remote_items: list[PlannedItem] = []
        for cidr in local_cidrs:
            it, _ = ensure_inline_address(objects, naming, ctx=ctx, target_vsys=options.target_vsys, kind="inline_network", value=cidr)
            if it is not None:
                local_items.append(it)
        for cidr in remote_cidrs:
            it, _ = ensure_inline_address(objects, naming, ctx=ctx, target_vsys=options.target_vsys, kind="inline_network", value=cidr)
            if it is not None:
                remote_items.append(it)

        local_names = tuple(it.target_name for it in local_items if it.target_name)
        remote_names = tuple(it.target_name for it in remote_items if it.target_name)
        base_deps = tuple(dict.fromkeys((tun_id, tun_zone_id, *(it.item_id for it in local_items), *(it.item_id for it in remote_items))))
        local_zones = tuple(proof.target_zones)

        for direction, from_zones, to_zones, src_names, dst_names in (
            ("out", local_zones, (tun_zone,), local_names, remote_names),
            ("in", (tun_zone,), local_zones, remote_names, local_names),
        ):
            iid = stable_id("pan_sec", ctx, "sysopt_vpn", vlabel, direction)
            rname = naming.allocate(
                source_context=ctx, source_kind="security_rule",
                raw_name=f"ASA_VPN_{tun_name}_{direction.upper()}_{rule_seq}", object_type="security_rule",
            ).target_name
            rule_order = rule_seq
            rule_seq += 1
            bp = ("rulebase", "security", "rules", rname)
            paths = (
                *[(*bp, "from", z) for z in from_zones],
                *[(*bp, "to", z) for z in to_zones],
                *[(*bp, "source", s) for s in src_names],
                *[(*bp, "destination", d) for d in dst_names],
                (*bp, "application", "any"),
                (*bp, "service", "any"),
                (*bp, "action", "allow"),
                (*bp, "description", f"ASA sysopt connection permit-vpn ({vlabel})"),
            )
            result.items.append(
                PlannedItem(
                    item_id=iid, family="security_rule", section="security-rule",
                    source_references=(f"sysopt_permit_vpn:{vlabel}:{direction}",),
                    source_context=ctx, target_name=rname, target_vsys=options.target_vsys,
                    set_paths=paths,
                    canonical_fields=(
                        ("from", from_zones),
                        ("to", to_zones),
                        ("source", src_names),
                        ("destination", dst_names),
                        ("application", ("any",)),
                        ("service", ("any",)),
                        ("action", ("allow",)),
                    ),
                    planning_status=PlanningStatus.SUPPORTED, target_action=TargetAction.CREATE,
                    validation_status=ValidationStatus.VERIFIED, dependencies=base_deps, source_order=rule_order,
                )
            )
    return rule_seq


def plan_policies_with_nat_reconciliation(
    scoped: ScopedASAConfig,
    naming: DeterministicNamingRegistry,
    objects: ObjectPlanResult,
    services: ServicePlanResult,
    schedules: SchedulePlanResult,
    topology: TopologyPlanResult,
    routes: RoutePlanResult,
    nat: NATPlanResult,
    vpn: VPNPlanResult,
    options: ASAPAMigrationOptions,
) -> PolicyPlanResult:
    """Plan PAN-OS 11.1 Security Rules applying Pre-NAT Address / Post-NAT Zone reconciliation."""
    result = PolicyPlanResult()
    ctx = scoped.scope.selected_context
    ingress_bindings, global_acls, roles = _classify_acls(scoped)

    outbound_acls = [n for n, r in roles.items() if r == "egress_interface_acl"]
    scope_blockers: list[tuple[str, str]] = []
    active_global_acl: str | None = None
    if len(global_acls) > 1:
        msg = f"Unsupported multiple ASA global ACLs: {', '.join(global_acls)}"
        scope_blockers.append(("UNSUPPORTED_SOURCE_FEATURE", msg))
        result.decisions.append(
            MigrationDecision(
                decision_id=stable_id("dec", "pan-global-acl", ctx, global_acls),
                code="UNSUPPORTED_SOURCE_FEATURE", severity="blocker", source_context=ctx,
                source_reference=",".join(global_acls), reason=msg,
                required_action="Consolidate into a single ASA global ACL or per-interface ACLs.",
            )
        )
    elif len(global_acls) == 1:
        active_global_acl = global_acls[0]

    if outbound_acls:
        msg = f"Unsupported ASA outbound ACL(s): {', '.join(sorted(outbound_acls))}"
        scope_blockers.append(("UNSUPPORTED_SOURCE_FEATURE", msg))
        result.decisions.append(
            MigrationDecision(
                decision_id=stable_id("dec", "pan-outbound-acl", ctx, outbound_acls),
                code="UNSUPPORTED_SOURCE_FEATURE", severity="blocker", source_context=ctx,
                source_reference=",".join(sorted(outbound_acls)), reason=msg,
                required_action="Merge outbound ACL restrictions manually.",
            )
        )

    nat_items_by_id = {it.item_id: it for it in nat.items}
    egress_overrides = options.normalized_egress_overrides()
    rule_seq = 1

    if active_global_acl is not None:
        global_aces = _sorted_aces(scoped, active_global_acl)
        active_ifaces = sorted(
            (b for b in topology.bindings_by_nameif.values() if not b.management_only),
            key=lambda b: b.source_nameif,
        )
        handled_binding_ids: set[int] = set()
        for src_b in active_ifaces:
            match_scope = f"ingress:{src_b.source_nameif}"
            iface_bindings = [
                (acl_name, b)
                for acl_name in sorted(ingress_bindings)
                for b in ingress_bindings[acl_name]
                if (getattr(b, "interface", "") or "") in {src_b.source_nameif, src_b.source_hardware_name}
            ]
            for acl_name, b in iface_bindings:
                handled_binding_ids.add(id(b))
                for ace in _sorted_aces(scoped, acl_name):
                    _plan_ace_item(
                        ace=ace, acl_name=acl_name, ace_ref=f"{acl_name}:{ace.id}",
                        match_scope=match_scope, src_if_name=src_b.source_nameif, src_b=src_b,
                        raw_rule_name=f"ASA_{acl_name}_{rule_seq}", rule_order=rule_seq,
                        ctx=ctx, scope_blockers=scope_blockers, naming=naming, objects=objects,
                        services=services, schedules=schedules, topology=topology, routes=routes,
                        nat=nat, nat_items_by_id=nat_items_by_id, vpn=vpn, options=options,
                        egress_overrides=egress_overrides, result=result,
                    )
                    rule_seq += 1
            if not src_b.is_shutdown:
                for ace in global_aces:
                    _plan_ace_item(
                        ace=ace, acl_name=active_global_acl,
                        ace_ref=f"{active_global_acl}@{src_b.source_nameif}:{ace.id}",
                        match_scope=match_scope, src_if_name=src_b.source_nameif, src_b=src_b,
                        raw_rule_name=f"ASA_{active_global_acl}_{src_b.source_nameif}_{rule_seq}",
                        rule_order=rule_seq, ctx=ctx, scope_blockers=scope_blockers, naming=naming,
                        objects=objects, services=services, schedules=schedules, topology=topology,
                        routes=routes, nat=nat, nat_items_by_id=nat_items_by_id, vpn=vpn,
                        options=options, egress_overrides=egress_overrides, result=result,
                    )
                    rule_seq += 1

        for acl_name in sorted(ingress_bindings):
            for b in ingress_bindings[acl_name]:
                if id(b) in handled_binding_ids:
                    continue
                src_if_name = getattr(b, "interface", "") or ""
                src_b = topology.bindings_by_nameif.get(src_if_name) or topology.bindings_by_hw.get(src_if_name)
                for ace in _sorted_aces(scoped, acl_name):
                    _plan_ace_item(
                        ace=ace, acl_name=acl_name, ace_ref=f"{acl_name}:{ace.id}",
                        match_scope=f"ingress:{src_if_name}", src_if_name=src_if_name, src_b=src_b,
                        raw_rule_name=f"ASA_{acl_name}_{rule_seq}", rule_order=rule_seq,
                        ctx=ctx, scope_blockers=scope_blockers, naming=naming, objects=objects,
                        services=services, schedules=schedules, topology=topology, routes=routes,
                        nat=nat, nat_items_by_id=nat_items_by_id, vpn=vpn, options=options,
                        egress_overrides=egress_overrides, result=result,
                    )
                    rule_seq += 1

        if not active_ifaces:
            for ace in global_aces:
                _plan_ace_item(
                    ace=ace, acl_name=active_global_acl, ace_ref=f"{active_global_acl}:{ace.id}",
                    match_scope=f"global:{active_global_acl}", src_if_name="global", src_b=None,
                    raw_rule_name=f"ASA_{active_global_acl}_{rule_seq}", rule_order=rule_seq,
                    ctx=ctx, scope_blockers=scope_blockers, naming=naming, objects=objects,
                    services=services, schedules=schedules, topology=topology, routes=routes,
                    nat=nat, nat_items_by_id=nat_items_by_id, vpn=vpn, options=options,
                    egress_overrides=egress_overrides, result=result,
                )
                rule_seq += 1
    else:
        for acl_name in sorted(ingress_bindings):
            bindings = ingress_bindings[acl_name]
            aces = _sorted_aces(scoped, acl_name)
            for binding in bindings:
                src_if_name = getattr(binding, "interface", "") or ""
                src_b = topology.bindings_by_nameif.get(src_if_name) or topology.bindings_by_hw.get(src_if_name)
                for ace in aces:
                    _plan_ace_item(
                        ace=ace, acl_name=acl_name, ace_ref=f"{acl_name}:{ace.id}",
                        match_scope=f"ingress:{src_if_name}", src_if_name=src_if_name, src_b=src_b,
                        raw_rule_name=f"ASA_{acl_name}_{rule_seq}", rule_order=rule_seq,
                        ctx=ctx, scope_blockers=scope_blockers, naming=naming, objects=objects,
                        services=services, schedules=schedules, topology=topology, routes=routes,
                        nat=nat, nat_items_by_id=nat_items_by_id, vpn=vpn, options=options,
                        egress_overrides=egress_overrides, result=result,
                    )
                    rule_seq += 1

    rule_seq = _plan_implicit_security_level_policies(
        scoped=scoped,
        ingress_bindings=ingress_bindings,
        has_global_acl=bool(global_acls),
        scope_blockers=scope_blockers,
        naming=naming,
        topology=topology,
        options=options,
        ctx=ctx,
        rule_seq=rule_seq,
        result=result,
    )
    rule_seq = _plan_sysopt_vpn_bypass_policies(
        naming=naming,
        objects=objects,
        topology=topology,
        routes=routes,
        vpn=vpn,
        options=options,
        ctx=ctx,
        rule_seq=rule_seq,
        result=result,
    )

    # Fail-closed DENY overlap propagation
    items_by_id = {it.item_id: it for it in result.items}
    sem_extra = compute_acl_semantic_dependencies(result.match_records, items_by_id)
    if sem_extra:
        result.items = [
            replace(it, semantic_dependencies=tuple(dict.fromkeys((*it.semantic_dependencies, *sem_extra[it.item_id]))))
            if it.item_id in sem_extra
            else it
            for it in result.items
        ]

    return result
