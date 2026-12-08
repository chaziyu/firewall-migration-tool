"""Multi-pass Semantic Reconciliation across VPN, Routing, NAT, and Firewall Policies."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Any

from ..models import MigrationDecision, PlannedItem, PlanningStatus, TargetAction, ValidationStatus, stable_id
from ..options import ASAFGMigrationOptions
from ..semantics.address_space import TriState
from ..semantics.egress_proof import EgressProofStatus, prove_egress
from .nat import NATPlanResult
from .policies import PolicyPlanResult
from .routes import RoutePlanResult
from .topology import TopologyPlanResult


@dataclass
class ReconciliationResult:
    policy_items: list[PlannedItem] = field(default_factory=list)
    decisions: list[MigrationDecision] = field(default_factory=list)
    cleared_decision_ids: set[str] = field(default_factory=set)
    notes: list[str] = field(default_factory=list)
    recomputed_egress_proofs: list[dict[str, Any]] = field(default_factory=list)


def reconcile_policies_with_nat_and_vpn(
    *,
    policies: PolicyPlanResult,
    nat: NATPlanResult,
    routes: RoutePlanResult,
    topology: TopologyPlanResult,
    vpn_spaces: tuple[tuple[str, Any, str], ...] = (),
    vpn_item_ids_by_space: tuple[tuple[str, Any], ...] = (),
    options: ASAFGMigrationOptions,
) -> ReconciliationResult:
    """Re-verify policy egress, VIP/DNAT matching, service matching, and NAT/VPN semantic blocks."""
    rec = ReconciliationResult()
    nat_items_by_id = {it.item_id: it for it in nat.items}
    egress_overrides = options.normalized_egress_overrides()

    for pol_item in policies.items:
        pctx = policies.policy_contexts.get(pol_item.item_id)
        if pctx is None:
            rec.policy_items.append(pol_item)
            continue

        dst_space = pctx["dst_space"]
        src_space = pctx["src_space"]
        svc_terms = pctx["svc_terms"]
        ace = pctx["ace"]
        src_binding = pctx["src_binding"]
        initial_proof = pctx["proof"]
        ace_ref = pol_item.source_references[0]

        sem_deps = list(pol_item.semantic_dependencies)
        new_reasons = list(pol_item.reasons)
        new_codes = list(pol_item.decision_codes)
        new_settings = dict(pol_item.settings)
        new_vstatus = pol_item.validation_status
        new_pstatus = pol_item.planning_status
        new_taction = pol_item.target_action

        # 1. Check overlapping NAT domains (including blocked NAT rules)
        for nd in nat.domains:
            if nd.inactive:
                continue
            ov_dst = dst_space.overlaps(nd.real_destination) if not nd.real_destination.is_empty else TriState.FALSE
            ov_src = src_space.overlaps(nd.real_source) if not nd.real_source.is_empty else TriState.FALSE
            ov_vip_real = dst_space.overlaps(nd.real_source) if nd.nat_kind in {"static_nat", "static_pat"} else TriState.FALSE
            if ov_dst is not TriState.FALSE or ov_src is not TriState.FALSE or ov_vip_real is not TriState.FALSE:
                nat_item = nat_items_by_id.get(nd.item_id)
                if nat_item is not None and (
                    nat_item.planning_status is not PlanningStatus.SUPPORTED
                    or nat_item.validation_status in {
                        ValidationStatus.BLOCKED,
                        ValidationStatus.CONFLICT,
                        ValidationStatus.DEPENDENCY_BLOCKED,
                        ValidationStatus.SEMANTIC_BLOCKED,
                    }
                ):
                    sem_deps.append(nd.item_id)

        # 2. Check VIP / Static PAT reconciliation
        matched_inbound_vip = None
        for vip in nat.vip_records:
            vip_real = vip["real_space"]
            ov = dst_space.overlaps(vip_real)
            if ov is TriState.TRUE:
                vip_item = nat_items_by_id.get(vip["item_id"])
                if (
                    src_binding is not None
                    and vip["extintf"] == src_binding.target_policy_interface
                    and vip_item is not None
                    and vip_item.planning_status is PlanningStatus.SUPPORTED
                    and vip_item.validation_status is ValidationStatus.VERIFIED
                ):
                    matched_inbound_vip = vip
                if vip["has_service_constraint"] and vip["real_port"] is not None:
                    if svc_terms:
                        matches_real_port = any(
                            t.protocol == vip["protocol"]
                            and (not t.destination_ports or any(dp.overlaps(vip["real_port"]) for dp in t.destination_ports))
                            for t in svc_terms
                        )
                        if not matches_real_port:
                            rec.notes.append(
                                f"Policy '{ace_ref}' overlaps VIP '{vip['vip_name']}' real IP but targets different ports (direct vs translated access)."
                            )
                src_sub = src_space.is_subset_of(vip["source_filter"])
                if src_sub is TriState.FALSE:
                    rec.notes.append(
                        f"Policy '{ace_ref}' source is broader than VIP '{vip['vip_name']}' source filter; verify direct vs VIP access."
                    )

        if (
            initial_proof.status is EgressProofStatus.NAT_DEPENDENT
            and matched_inbound_vip is not None
            and pol_item.validation_status is ValidationStatus.BLOCKED
            and list(pol_item.decision_codes) == ["MISSING_EGRESS_PROOF"]
        ):
            override = egress_overrides.get(ace_ref) or egress_overrides.get(ace.id) or ()
            re_proof = prove_egress(
                destination_space=dst_space,
                address_family="ipv4",
                topology=topology,
                routes=routes,
                vpn_spaces=vpn_spaces,
                allow_default_route=options.allow_default_route_egress,
                explicit_override=override,
            )
            rec.recomputed_egress_proofs.append({"item_id": pol_item.item_id, "ace": ace_ref, **re_proof.to_dict()})
            if (
                re_proof.status
                in {
                    EgressProofStatus.PROVEN_SINGLE,
                    EgressProofStatus.PROVEN_MULTIPLE,
                    EgressProofStatus.DEFAULT_ROUTE_PROVEN,
                    EgressProofStatus.VPN_DEPENDENT,
                }
                and re_proof.target_egress_interfaces
            ):
                src_name = pctx["src_name"]
                dst_name = pctx["dst_name"]
                svc_name = pctx["svc_name"]
                fg_action = pctx["action"]
                sched_target = pctx["schedule"]
                remark_text = pctx.get("remark")
                new_settings = {
                    "name": (f"ASA_{pol_item.metadata_dict().get('acl_name', 'ACL')}_{pol_item.target_name}"[:35],),
                    "srcintf": (src_binding.target_policy_interface,),
                    "dstintf": re_proof.target_egress_interfaces,
                    "srcaddr": (src_name,),
                    "dstaddr": (dst_name,),
                    "action": (fg_action,),
                    "schedule": (sched_target,),
                    "service": (svc_name,),
                }
                if getattr(ace, "log_enabled", False):
                    new_settings["logtraffic"] = ("all",)
                if getattr(ace, "inactive", False):
                    new_settings["status"] = ("disable",)
                if remark_text:
                    new_settings["comments"] = (str(remark_text)[:1023],)
                new_pstatus = PlanningStatus.SUPPORTED
                new_taction = TargetAction.CREATE
                new_vstatus = ValidationStatus.VERIFIED
                new_codes = [c for c in new_codes if c != "MISSING_EGRESS_PROOF"]
                new_reasons = [r for r in new_reasons if "NAT_DEPENDENT" not in r]
                rec.cleared_decision_ids.add(stable_id("dec", "pol-blk", pol_item.item_id))
                rec.notes.append(
                    f"Policy '{ace_ref}' reconciled against VIP '{matched_inbound_vip['vip_name']}' -> dstintf {', '.join(re_proof.target_egress_interfaces)}."
                )

        # 3. Re-prove Egress including VPN tunnel routes
        elif vpn_spaces:
            override = egress_overrides.get(ace_ref) or egress_overrides.get(ace.id) or ()
            re_proof = prove_egress(
                destination_space=dst_space,
                address_family="ipv4",
                topology=topology,
                routes=routes,
                vpn_spaces=vpn_spaces,
                allow_default_route=options.allow_default_route_egress,
                explicit_override=override,
            )
            rec.recomputed_egress_proofs.append({"item_id": pol_item.item_id, "ace": ace_ref, **re_proof.to_dict()})
            if re_proof.status in {EgressProofStatus.VPN_DEPENDENT, EgressProofStatus.PROVEN_SINGLE, EgressProofStatus.PROVEN_MULTIPLE}:
                if re_proof.target_egress_interfaces and tuple(new_settings.get("dstintf", ())) != re_proof.target_egress_interfaces:
                    new_settings["dstintf"] = re_proof.target_egress_interfaces
                    rec.notes.append(
                        f"Policy '{ace_ref}' dstintf reconciled to {', '.join(re_proof.target_egress_interfaces)} after VPN/routing reconciliation."
                    )

        # 4. Link blocked VPN spaces
        for vpn_id, vpn_sp in vpn_item_ids_by_space:
            if dst_space.overlaps(vpn_sp) is not TriState.FALSE or src_space.overlaps(vpn_sp) is not TriState.FALSE:
                sem_deps.append(vpn_id)

        rec.policy_items.append(
            replace(
                pol_item,
                settings=tuple(new_settings.items()),
                planning_status=new_pstatus,
                target_action=new_taction,
                semantic_dependencies=tuple(dict.fromkeys(sem_deps)),
                validation_status=new_vstatus,
                decision_codes=tuple(dict.fromkeys(new_codes)),
                reasons=tuple(dict.fromkeys(new_reasons)),
            )
        )

    return rec
