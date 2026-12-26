"""Multi-pass Orchestrator & PairMigrationPlanner for Cisco ASA -> Palo Alto PAN-OS 11.1."""

from __future__ import annotations

from typing import Any

from ..asa_offline import validate_planning_scope
from .design.deterministic import finalize_deterministic_plan, sort_items_deterministically
from .design.safety_validation import resolve_safety_fixed_point
from .models import ASAPAMigrationPlan
from .options import ASAPAMigrationOptions
from .planning.naming import DeterministicNamingRegistry
from .planning.nat import plan_nat
from .planning.objects import plan_objects
from .planning.policies import plan_policies_with_nat_reconciliation
from .planning.routes import plan_routes
from .planning.schedules import plan_schedules
from .planning.services import plan_services
from .planning.source_scope import resolve_source_scope
from .planning.topology import plan_topology
from .planning.vpn import plan_vpn
from .target.requirements import verify_offline_constraints


def _coerce_options(options: ASAPAMigrationOptions | dict[str, Any] | None) -> ASAPAMigrationOptions:
    if isinstance(options, ASAPAMigrationOptions):
        return options
    if options is None:
        return ASAPAMigrationOptions()
    if isinstance(options, dict):
        return ASAPAMigrationOptions(**options)
    raise TypeError("options must be ASAPAMigrationOptions, dict, or None")


def plan_migration(
    source: Any,
    derived: Any,
    options: ASAPAMigrationOptions | dict[str, Any] | None = None,
    *,
    planning_scope: str = "full",
) -> ASAPAMigrationPlan:
    scope_name = validate_planning_scope(planning_scope)
    opts = _coerce_options(options)
    scoped, scope, scope_decs = resolve_source_scope(source, derived, opts)
    req_check = verify_offline_constraints(opts)

    if scoped is None or scope.blocked:
        base = ASAPAMigrationPlan(
            target_vsys=opts.target_vsys,
            virtual_router=opts.virtual_router,
            scope=scope,
            items=(),
            decisions=(*scope_decs, *req_check.decisions),
            findings=tuple(dict.fromkeys((*scope.issues, *req_check.blockers))),
            target_requirements=req_check.to_dict(),
            deployment_ready=False,
            deployment_blockers=tuple(dict.fromkeys((*scope.issues, *req_check.blockers))),
        )
        return finalize_deterministic_plan(base)

    naming = DeterministicNamingRegistry(opts.target_vsys, rename_on_conflict=opts.rename_on_conflict)

    # Early branch for isolated object scopes: skip topology, schedules, routes, NAT, VPN, policies.
    if scope_name != "full":
        items_parts = []
        decs_parts = [*scope_decs, *req_check.decisions]
        if scope_name in {"addresses", "objects"}:
            objs = plan_objects(scoped, naming, opts.target_vsys)
            items_parts.extend(objs.items)
            decs_parts.extend(objs.decisions)
        if scope_name in {"services", "objects"}:
            svcs = plan_services(scoped, naming, opts.target_vsys)
            items_parts.extend(svcs.items)
            decs_parts.extend(svcs.decisions)
        raw_items = sort_items_deterministically(tuple(items_parts))
        safe_items, final_decs = resolve_safety_fixed_point(raw_items, tuple(decs_parts))
        dedup_decs = tuple({d.decision_id: d for d in final_decs}.values())
        findings = list(scope.issues)
        findings.extend(req_check.blockers)
        plan = ASAPAMigrationPlan(
            target_vsys=opts.target_vsys,
            virtual_router=opts.virtual_router,
            scope=scope,
            items=safe_items,
            decisions=dedup_decs,
            findings=tuple(dict.fromkeys(findings)),
            object_mapping=naming.mapping_pairs(),
            target_requirements=req_check.to_dict(),
            deployment_ready=False,
            deployment_blockers=tuple(dict.fromkeys(req_check.blockers)),
        )
        return finalize_deterministic_plan(plan)

    objs = plan_objects(scoped, naming, opts.target_vsys)
    svcs = plan_services(scoped, naming, opts.target_vsys)
    scheds = plan_schedules(scoped, naming, opts)
    topo = plan_topology(scoped, naming, opts)
    routes = plan_routes(scoped, derived, topo, opts)
    nat = plan_nat(scoped, derived, naming, objs, svcs, topo, opts)
    vpn = plan_vpn(scoped, derived, naming, objs, topo, routes, opts)
    pols = plan_policies_with_nat_reconciliation(scoped, naming, objs, svcs, scheds, topo, routes, nat, vpn, opts)

    raw_items = sort_items_deterministically(
        (*topo.items, *objs.items, *svcs.items, *scheds.items, *routes.items, *nat.items, *vpn.items, *pols.items)
    )
    raw_decs = (
        *scope_decs, *req_check.decisions, *topo.decisions, *objs.decisions, *svcs.decisions,
        *scheds.decisions, *routes.decisions, *nat.decisions, *vpn.decisions, *pols.decisions,
    )
    safe_items, final_decs = resolve_safety_fixed_point(raw_items, raw_decs)
    dedup_decs = tuple({d.decision_id: d for d in final_decs}.values())

    findings = list(scope.issues)
    findings.extend(req_check.blockers)

    t_index_docs = tuple(
        {
            "rule_name": e.rule_name,
            "nat_kind": e.nat_kind,
            "nat_rule_order": e.nat_rule_order,
            "ingress_zone": e.ingress_zone,
            "pre_nat_destination_zone": e.pre_nat_destination_zone,
            "post_nat_destination_zone": e.post_nat_destination_zone,
            "original_destination": e.original_destination.to_cidrs(),
            "translated_destination": e.translated_destination.to_cidrs(),
            "direction": e.direction,
        }
        for e in nat.translation_index
    )

    plan = ASAPAMigrationPlan(
        target_vsys=opts.target_vsys,
        virtual_router=opts.virtual_router,
        scope=scope,
        items=safe_items,
        decisions=dedup_decs,
        findings=tuple(dict.fromkeys(findings)),
        object_mapping=naming.mapping_pairs(),
        egress_proofs=tuple(pols.egress_proofs),
        nat_precedence=tuple(nat.precedence_table),
        translation_index=t_index_docs,
        reconciliation_notes=tuple(pols.reconciliation_notes),
        target_requirements=req_check.to_dict(),
        deployment_ready=False,
        deployment_blockers=tuple(dict.fromkeys(req_check.blockers)),
    )
    return finalize_deterministic_plan(plan)


class CiscoASAToPaloAltoPlanner:
    source_vendor = "cisco_asa"
    target_vendor = "palo_alto"

    def plan(
        self,
        source: Any,
        derived: Any,
        options: ASAPAMigrationOptions | dict[str, Any] | None = None,
        *,
        planning_scope: str = "full",
    ) -> ASAPAMigrationPlan:
        return plan_migration(
            source,
            derived,
            options,
            planning_scope=planning_scope,
        )
