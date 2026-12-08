"""Cisco ASA ACL Classification, Policy Intent Planning, and Egress/Safety Checks."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Any

from ..models import MigrationDecision, PlannedItem, PlanningStatus, TargetAction, ValidationStatus, stable_id
from ..options import ASAFGMigrationOptions
from ..semantics.address_space import AddressSpace
from ..semantics.egress_proof import EgressProofStatus, prove_egress
from ..semantics.policy_overlap import PolicyMatchRecord, compute_acl_semantic_dependencies
from ..semantics.traffic_match import TrafficMatch
from .naming import DeterministicNamingRegistry
from .objects import ObjectPlanResult, resolve_endpoint_to_target
from .routes import RoutePlanResult
from .schedules import SchedulePlanResult
from .services import ServicePlanResult, ServiceTerm, resolve_acl_service_to_target
from .source_scope import ScopedASAConfig
from .topology import TopologyPlanResult


@dataclass
class PolicyPlanResult:
    items: list[PlannedItem] = field(default_factory=list)
    decisions: list[MigrationDecision] = field(default_factory=list)
    egress_proofs: list[dict[str, Any]] = field(default_factory=list)
    match_records: list[PolicyMatchRecord] = field(default_factory=list)
    policy_contexts: dict[str, dict[str, Any]] = field(default_factory=dict)


def _classify_acls(scoped: ScopedASAConfig) -> tuple[dict[str, list[Any]], dict[str, str]]:
    """Classify ACL names by consumer role so crypto/management/vpn-filter ACLs never become firewall policies."""
    roles: dict[str, str] = {}
    ingress_bindings: dict[str, list[Any]] = {}

    for cm in scoped.crypto_maps:
        if getattr(cm, "acl_name", None):
            roles[cm.acl_name] = "crypto_acl"
    for iface in scoped.interfaces:
        if getattr(iface, "ipsec_policy_acl", None):
            roles[iface.ipsec_policy_acl] = "crypto_acl"
    for gp in scoped.group_policies:
        if getattr(gp, "vpn_filter_acl", None):
            roles[gp.vpn_filter_acl] = "vpn_filter"
        if getattr(gp, "split_tunnel_acl", None):
            roles[gp.split_tunnel_acl] = "split_tunnel"
    for nat in scoped.nat_rules:
        if getattr(nat, "access_list", None):
            roles[nat.access_list] = "nat_acl"
    for rm in scoped.route_maps:
        for rr in getattr(rm, "rules", ()) or ():
            for acl_n in getattr(rr, "match_acls", ()) or ():
                roles[acl_n] = "route_map_acl"

    for binding in scoped.acl_bindings:
        direction = (getattr(binding, "direction", None) or "").lower()
        if getattr(binding, "control_plane", False):
            roles[binding.acl_name] = "management_acl"
        elif direction == "global":
            roles[binding.acl_name] = "global_acl"
        elif direction == "out":
            roles[binding.acl_name] = "egress_interface_acl"
        elif direction == "in":
            roles[binding.acl_name] = "ingress_interface_acl"
            ingress_bindings.setdefault(binding.acl_name, []).append(binding)

    return ingress_bindings, roles


def _terms_to_match_fields(terms: tuple[ServiceTerm, ...]) -> tuple[tuple[int, ...], tuple[Any, ...], tuple[Any, ...], bool]:
    if not terms:
        return (), (), (), True
    protos = tuple(sorted({t.protocol for t in terms if t.protocol != 0}))
    src_ports = tuple(p for t in terms for p in t.source_ports)
    dst_ports = tuple(p for t in terms for p in t.destination_ports)
    return protos, src_ports, dst_ports, False


def plan_policies(
    scoped: ScopedASAConfig,
    naming: DeterministicNamingRegistry,
    objects: ObjectPlanResult,
    services: ServicePlanResult,
    schedules: SchedulePlanResult,
    topology: TopologyPlanResult,
    routes: RoutePlanResult,
    options: ASAFGMigrationOptions,
    *,
    nat_divert_info: tuple[tuple[str, AddressSpace, str], ...] = (),
    vpn_spaces: tuple[tuple[str, AddressSpace, str], ...] = (),
) -> PolicyPlanResult:
    """Plan FortiGate firewall policies from ingress ASA ACLs with fail-closed egress & overlap checks."""
    result = PolicyPlanResult()
    ctx = scoped.scope.selected_context
    ingress_bindings, roles = _classify_acls(scoped)

    # Detect global / outbound ACLs / same-security / management-only semantics that affect ingress security guarantees
    global_acls = [name for name, role in roles.items() if role == "global_acl"]
    outbound_acls = [name for name, role in roles.items() if role == "egress_interface_acl"]
    mgmt_only_ifaces = [b.source_nameif for b in topology.bindings_by_nameif.values() if b.management_only]
    security_levels = {b.security_level for b in topology.bindings_by_nameif.values() if b.security_level is not None}

    scope_blockers: list[tuple[str, str]] = []  # (code, reason)
    if global_acls:
        msg = f"Unsupported ASA global ACL(s) present ({', '.join(sorted(global_acls))}); effective ingress permissions cannot be proven."
        scope_blockers.append(("UNSUPPORTED_SOURCE_FEATURE", msg))
        result.decisions.append(
            MigrationDecision(
                decision_id=stable_id("dec", "global-acl", ctx, global_acls),
                code="UNSUPPORTED_SOURCE_FEATURE",
                severity="blocker",
                source_context=ctx,
                source_reference=",".join(sorted(global_acls)),
                reason=msg,
                required_action="Fold global ACL rules explicitly into per-interface policies and verify.",
            )
        )
    if outbound_acls:
        msg = f"Unsupported ASA outbound ACL(s) present ({', '.join(sorted(outbound_acls))}); egress filtering is not auto-merged with ingress policies."
        scope_blockers.append(("UNSUPPORTED_SOURCE_FEATURE", msg))
        result.decisions.append(
            MigrationDecision(
                decision_id=stable_id("dec", "outbound-acl", ctx, outbound_acls),
                code="UNSUPPORTED_SOURCE_FEATURE",
                severity="blocker",
                source_context=ctx,
                source_reference=",".join(sorted(outbound_acls)),
                reason=msg,
                required_action="Merge outbound ACL restrictions manually into target policies.",
            )
        )
    if scoped.same_security_inter and len(security_levels) >= 1 and not options.allow_same_security_override:
        # Only warn unless no ingress ACL exists on those interfaces
        pass

    # Detect interfaces without ingress ACLs that might rely on implicit security-level permit
    for nameif, binding in sorted(topology.bindings_by_nameif.items()):
        has_in_acl = any(
            getattr(b, "interface", None) and b.interface.casefold() == nameif.casefold()
            for blist in ingress_bindings.values()
            for b in blist
        )
        if not has_in_acl and not binding.management_only:
            result.decisions.append(
                MigrationDecision(
                    decision_id=stable_id("dec", "sec-level", ctx, nameif),
                    code="UNSUPPORTED_SOURCE_FEATURE",
                    severity="warning",
                    source_context=ctx,
                    source_reference=nameif,
                    reason=f"Interface '{nameif}' (security-level={binding.security_level}) has no ingress access-group; ASA implicit high->low security-level traffic is not auto-permitted in FortiGate.",
                    required_action="Confirm whether explicit FortiGate policies are needed for traffic entering this interface.",
                )
            )

    remarks_by_acl: dict[str, list[Any]] = {}
    for rem in scoped.acl_remarks:
        remarks_by_acl.setdefault(rem.acl_name, []).append(rem)

    policy_seq = 1
    egress_overrides = options.normalized_egress_overrides()

    # Process each ingress ACL in deterministic order
    for acl_name in sorted(ingress_bindings):
        bindings = ingress_bindings[acl_name]
        acl_rules = sorted(
            [r for r in scoped.access_rules if r.acl_name == acl_name],
            key=lambda r: (
                r.source_order if r.source_order is not None else 10**9,
                r.source_line_number if r.source_line_number is not None else 10**9,
                r.id,
            ),
        )
        acl_remarks = remarks_by_acl.get(acl_name, [])

        for binding in bindings:
            src_if_name = getattr(binding, "interface", "") or ""
            src_binding = topology.bindings_by_nameif.get(src_if_name) or topology.bindings_by_hw.get(src_if_name)

            for ace in acl_rules:
                ace_ref = f"{acl_name}:{ace.id}"
                item_id = stable_id("pol", ctx, src_if_name, acl_name, ace.id)
                rule_id_str = str(policy_seq)
                policy_seq += 1

                block_reasons: list[str] = []
                decision_codes: list[str] = []
                deps: list[str] = []

                if src_binding is None:
                    block_reasons.append(f"Ingress interface '{src_if_name}' has no mapped target FortiGate interface.")
                    decision_codes.append("MISSING_INTERFACE_MAPPING")
                else:
                    deps.append(src_binding.item_id)

                if src_if_name in mgmt_only_ifaces:
                    block_reasons.append(f"Interface '{src_if_name}' is ASA management-only; forwarding policies are blocked.")
                    decision_codes.append("UNSUPPORTED_SOURCE_FEATURE")

                for sc_code, sc_reason in scope_blockers:
                    block_reasons.append(sc_reason)
                    decision_codes.append(sc_code)

                action_raw = (getattr(ace, "action", None) or "").lower()
                if action_raw not in {"permit", "deny"}:
                    block_reasons.append(f"Unsupported ACE action '{action_raw}'.")
                    decision_codes.append("UNSUPPORTED_SOURCE_FEATURE")
                fg_action = "accept" if action_raw == "permit" else "deny"

                # Resolve endpoints
                src_name, src_dep, src_space, src_fam, src_err = resolve_endpoint_to_target(
                    getattr(ace, "source_endpoint", None),
                    objects,
                    naming,
                    source_context=ctx,
                    target_vdom=options.target_vdom,
                )
                if src_dep:
                    deps.append(src_dep)
                if src_err:
                    block_reasons.append(src_err)
                    decision_codes.append("UNRESOLVED_REFERENCE")

                dst_name, dst_dep, dst_space, dst_fam, dst_err = resolve_endpoint_to_target(
                    getattr(ace, "destination_endpoint", None),
                    objects,
                    naming,
                    source_context=ctx,
                    target_vdom=options.target_vdom,
                )
                if dst_dep:
                    deps.append(dst_dep)
                if dst_err:
                    block_reasons.append(dst_err)
                    decision_codes.append("UNRESOLVED_REFERENCE")

                if src_fam in {"ipv4", "ipv6"} and dst_fam in {"ipv4", "ipv6"} and src_fam != dst_fam:
                    block_reasons.append(f"Mismatched address families in ACE ({src_fam} vs {dst_fam}).")
                    decision_codes.append("UNSUPPORTED_SOURCE_FEATURE")

                eff_fam = "ipv6" if "ipv6" in {src_fam, dst_fam} else "ipv4"
                if eff_fam == "ipv6":
                    block_reasons.append("IPv6 firewall policy6 migration is not yet auto-enabled in this FortiGate profile.")
                    decision_codes.append("UNSUPPORTED_SOURCE_FEATURE")

                # Resolve service
                svc_name, svc_dep, svc_terms, svc_err = resolve_acl_service_to_target(
                    ace,
                    services,
                    naming,
                    source_context=ctx,
                    target_vdom=options.target_vdom,
                )
                if svc_dep:
                    deps.append(svc_dep)
                if svc_err:
                    block_reasons.append(svc_err)
                    decision_codes.append("UNSUPPORTED_SOURCE_FEATURE")

                # Resolve schedule (never substitute 'always' when missing/blocked)
                sched_target = "always"
                sched_unknown = False
                if getattr(ace, "time_range", None):
                    tr_item = schedules.by_source_name.get(ace.time_range)
                    if tr_item is None:
                        block_reasons.append(f"Unresolved ACL time-range '{ace.time_range}'.")
                        decision_codes.append("UNRESOLVED_REFERENCE")
                        sched_unknown = True
                    else:
                        deps.append(tr_item.item_id)
                        if tr_item.planning_status is not PlanningStatus.SUPPORTED or not tr_item.target_name:
                            block_reasons.append(f"Time-range '{ace.time_range}' cannot be converted; cannot substitute 'always'.")
                            decision_codes.append("UNSUPPORTED_SOURCE_FEATURE")
                            sched_unknown = True
                        else:
                            sched_target = tr_item.target_name

                # Egress Proof
                override = egress_overrides.get(ace_ref) or egress_overrides.get(ace.id) or ()
                proof = prove_egress(
                    destination_space=dst_space,
                    address_family=eff_fam,
                    topology=topology,
                    routes=routes,
                    vpn_spaces=vpn_spaces,
                    nat_divert_info=nat_divert_info,
                    allow_default_route=options.allow_default_route_egress,
                    explicit_override=override,
                )
                result.egress_proofs.append({"item_id": item_id, "ace": ace_ref, **proof.to_dict()})

                if proof.status in {
                    EgressProofStatus.UNREACHABLE,
                    EgressProofStatus.AMBIGUOUS,
                    EgressProofStatus.DYNAMIC_ROUTE_UNKNOWN,
                    EgressProofStatus.NAT_DEPENDENT,
                }:
                    block_reasons.append(f"Egress proof failed ({proof.status.value}): {proof.decision_reason}")
                    decision_codes.append("MISSING_EGRESS_PROOF")

                # Build TrafficMatch for overlap & reconciliation
                protos, src_ports, dst_ports, ports_unk = _terms_to_match_fields(svc_terms)
                tmatch = TrafficMatch(
                    source_context=ctx,
                    ingress_interfaces=(src_binding.target_policy_interface,) if src_binding else (),
                    egress_interfaces=proof.target_egress_interfaces,
                    ingress_unknown=src_binding is None,
                    egress_unknown=not proof.target_egress_interfaces,
                    address_family=eff_fam,
                    source_space=src_space,
                    destination_space=dst_space,
                    protocols=protos,
                    protocol_unknown=ports_unk,
                    source_ports=src_ports,
                    destination_ports=dst_ports,
                    ports_unknown=ports_unk,
                    schedule=sched_target,
                    schedule_unknown=sched_unknown,
                )
                result.match_records.append(
                    PolicyMatchRecord(
                        item_id=item_id,
                        acl_name=acl_name,
                        rule_order=policy_seq - 1,
                        action=fg_action,
                        inactive=bool(getattr(ace, "inactive", False)),
                        match=tmatch,
                    )
                )

                # Attach nearest remark if any
                remark_text = getattr(ace, "remark", None)
                if not remark_text and acl_remarks and getattr(ace, "source_order", None) is not None:
                    prior_rems = [r for r in acl_remarks if (r.source_order or 0) < ace.source_order]
                    if prior_rems:
                        remark_text = prior_rems[-1].remark

                notes: list[str] = []
                if getattr(ace, "log_enabled", False) and (getattr(ace, "log_level", None) or getattr(ace, "log_interval", None)):
                    notes.append("ASA log severity/interval has partial fidelity in FortiOS policy logtraffic.")

                if block_reasons:
                    reason = "; ".join(dict.fromkeys(block_reasons))
                    code = decision_codes[0] if decision_codes else "MISSING_EGRESS_PROOF"
                    item = PlannedItem(
                        item_id=item_id,
                        family="policy",
                        section="firewall policy",
                        source_references=(ace_ref,),
                        source_context=ctx,
                        target_name=rule_id_str,
                        target_vdom=options.target_vdom,
                        planning_status=PlanningStatus.MANUAL_REQUIRED if code in {"MISSING_EGRESS_PROOF", "MISSING_INTERFACE_MAPPING"} else PlanningStatus.UNSUPPORTED,
                        target_action=TargetAction.NONE,
                        validation_status=ValidationStatus.BLOCKED,
                        dependencies=tuple(dict.fromkeys(deps)),
                        decision_codes=tuple(dict.fromkeys(decision_codes)),
                        reasons=(reason,),
                        source_order=policy_seq - 1,
                        metadata=(("acl_name", acl_name), ("action", fg_action), ("inactive", bool(getattr(ace, "inactive", False)))),
                    )
                    result.items.append(item)
                    result.policy_contexts[item_id] = {
                        "ace": ace,
                        "src_name": src_name,
                        "dst_name": dst_name,
                        "svc_name": svc_name,
                        "src_space": src_space,
                        "dst_space": dst_space,
                        "svc_terms": svc_terms,
                        "src_binding": src_binding,
                        "proof": proof,
                        "match": tmatch,
                        "action": fg_action,
                        "schedule": sched_target,
                        "remark": remark_text,
                        "block_reasons": tuple(block_reasons),
                        "decision_codes": tuple(decision_codes),
                        "deps": tuple(deps),
                    }
                    result.decisions.append(
                        MigrationDecision(
                            decision_id=stable_id("dec", "pol-blk", item_id),
                            code=code,
                            severity="blocker",
                            source_context=ctx,
                            source_reference=ace_ref,
                            affected_items=(item_id,),
                            reason=reason,
                            required_action="Resolve egress proof, missing reference, or scope blocker before deployment.",
                            evidence=(proof.decision_reason,),
                        )
                    )
                    continue

                assert src_binding is not None and src_name and dst_name and svc_name
                dst_ifaces = proof.target_egress_interfaces
                settings: list[tuple[str, tuple[str, ...]]] = [
                    ("name", (f"ASA_{acl_name}_{rule_id_str}"[:35],)),
                    ("srcintf", (src_binding.target_policy_interface,)),
                    ("dstintf", dst_ifaces),
                    ("srcaddr", (src_name,)),
                    ("dstaddr", (dst_name,)),
                    ("action", (fg_action,)),
                    ("schedule", (sched_target,)),
                    ("service", (svc_name,)),
                ]
                if getattr(ace, "log_enabled", False):
                    settings.append(("logtraffic", ("all",)))
                if getattr(ace, "inactive", False):
                    settings.append(("status", ("disable",)))
                if remark_text:
                    settings.append(("comments", (str(remark_text)[:1023],)))

                item = PlannedItem(
                    item_id=item_id,
                    family="policy",
                    section="firewall policy",
                    source_references=(ace_ref,),
                    source_context=ctx,
                    target_name=rule_id_str,
                    target_vdom=options.target_vdom,
                    settings=tuple(settings),
                    planning_status=PlanningStatus.SUPPORTED,
                    target_action=TargetAction.CREATE,
                    validation_status=ValidationStatus.VERIFIED,
                    dependencies=tuple(dict.fromkeys(deps)),
                    reasons=tuple(notes),
                    source_order=policy_seq - 1,
                    metadata=(
                        ("acl_name", acl_name),
                        ("action", fg_action),
                        ("inactive", bool(getattr(ace, "inactive", False))),
                        ("src_if", src_binding.target_policy_interface),
                        ("dst_ifs", dst_ifaces),
                    ),
                )
                result.items.append(item)
                result.policy_contexts[item_id] = {
                    "ace": ace,
                    "src_name": src_name,
                    "dst_name": dst_name,
                    "svc_name": svc_name,
                    "src_space": src_space,
                    "dst_space": dst_space,
                    "svc_terms": svc_terms,
                    "src_binding": src_binding,
                    "proof": proof,
                    "match": tmatch,
                    "action": fg_action,
                    "schedule": sched_target,
                    "remark": remark_text,
                    "block_reasons": tuple(block_reasons),
                    "decision_codes": tuple(decision_codes),
                    "deps": tuple(deps),
                }

    # Fail-closed DENY overlap propagation within each ACL
    items_by_id = {it.item_id: it for it in result.items}
    sem_deps = compute_acl_semantic_dependencies(result.match_records, items_by_id)
    if sem_deps:
        updated_items: list[PlannedItem] = []
        for it in result.items:
            if it.item_id in sem_deps:
                updated_items.append(
                    replace(
                        it,
                        semantic_dependencies=tuple(dict.fromkeys((*it.semantic_dependencies, *sem_deps[it.item_id]))),
                    )
                )
            else:
                updated_items.append(it)
        result.items = updated_items

    return result
