"""Multi-pass Orchestrator & PairMigrationPlanner for Cisco ASA -> FortiGate (7.4.6)."""

from __future__ import annotations

from typing import Any

from ..asa_offline import validate_planning_scope
from .design.deterministic import finalize_deterministic_plan, sort_items_deterministically
from .design.safety_validation import resolve_safety_fixed_point
from .models import ASAFGMigrationPlan
from .options import ASAFGMigrationOptions
from .planning.naming import DeterministicNamingRegistry
from .planning.nat import plan_nat
from .planning.objects import plan_network_objects_and_groups
from .planning.policies import plan_policies
from .planning.reconciliation import reconcile_policies_with_nat_and_vpn
from .planning.routes import plan_routes
from .planning.schedules import plan_schedules
from .planning.services import plan_services_and_groups
from .planning.source_scope import resolve_source_scope
from .planning.topology import plan_topology
from .planning.vpn import plan_vpn
from .target.requirements import verify_offline_constraints
from .validation.ordering import assign_offline_rule_order


def _coerce_options(options: ASAFGMigrationOptions | dict[str, Any] | None) -> ASAFGMigrationOptions:
    if isinstance(options, ASAFGMigrationOptions):
        return options
    if options is None:
        return ASAFGMigrationOptions()
    if isinstance(options, dict):
        return ASAFGMigrationOptions(**options)
    raise TypeError("options must be ASAFGMigrationOptions, dict, or None")


def plan_migration(
    source: Any,
    derived: Any,
    options: ASAFGMigrationOptions | dict[str, Any] | None = None,
    *,
    planning_scope: str = "full",
) -> ASAFGMigrationPlan:
    """Execute deterministic source-only planning, reconciliation, and safety validation."""
    scope_name = validate_planning_scope(planning_scope)
    opts = _coerce_options(options)

    scoped, scope, scope_decs = resolve_source_scope(source, derived, opts)
    requires_central_nat = scope_name == "full" and bool(scoped and scoped.nat_rules)
    req_check = verify_offline_constraints(opts, requires_central_nat=requires_central_nat)

    if scoped is None or scope.blocked:
        base = ASAFGMigrationPlan(
            target_vdom=opts.target_vdom,
            vdom_mode=opts.vdom_mode,
            scope=scope,
            items=(),
            decisions=(*scope_decs, *req_check.decisions),
            findings=tuple(dict.fromkeys((*scope.issues, *req_check.blockers))),
            target_requirements=req_check.to_dict(),
            deployment_ready=False,
            deployment_blockers=tuple(dict.fromkeys((*scope.issues, *req_check.blockers))),
        )
        return finalize_deterministic_plan(base)

    naming = DeterministicNamingRegistry(opts.target_vdom, rename_on_conflict=opts.rename_on_conflict)

    # Early branch for isolated object scopes: skip topology, schedules, routes, NAT, VPN, policies, reconciliation.
    if scope_name != "full":
        items_parts = []
        decs_parts = [*scope_decs, *req_check.decisions]
        if scope_name in {"addresses", "objects"}:
            objs = plan_network_objects_and_groups(scoped, naming, opts.target_vdom)
            items_parts.extend(objs.items)
            decs_parts.extend(objs.decisions)
        if scope_name in {"services", "objects"}:
            svcs = plan_services_and_groups(scoped, naming, opts.target_vdom)
            items_parts.extend(svcs.items)
            decs_parts.extend(svcs.decisions)
        raw_items = sort_items_deterministically(tuple(items_parts))
        safe_items, final_decs = resolve_safety_fixed_point(raw_items, tuple(decs_parts))
        dedup_decs = tuple({d.decision_id: d for d in final_decs}.values())
        findings: list[str] = list(scope.issues)
        findings.extend(req_check.blockers)
        if getattr(source, "parse_errors", None):
            findings.append(f"Source ASA config has {len(source.parse_errors)} parse error(s); verify completeness.")
        plan = ASAFGMigrationPlan(
            target_vdom=opts.target_vdom,
            vdom_mode=opts.vdom_mode,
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

    objs = plan_network_objects_and_groups(scoped, naming, opts.target_vdom)
    svcs = plan_services_and_groups(scoped, naming, opts.target_vdom)
    scheds = plan_schedules(scoped, naming, opts)
    topo = plan_topology(scoped, naming, opts)
    routes = plan_routes(scoped, derived, topo, opts)
    nat = plan_nat(scoped, derived, naming, objs, svcs, topo, opts)
    vpn = plan_vpn(scoped, derived, naming, objs, svcs, topo, routes, opts)
    pols = plan_policies(
        scoped,
        naming,
        objs,
        svcs,
        scheds,
        topo,
        routes,
        opts,
        nat_divert_info=tuple(nat.nat_divert_info),
        vpn_spaces=tuple(vpn.vpn_spaces),
    )

    rec = reconcile_policies_with_nat_and_vpn(
        policies=pols,
        nat=nat,
        routes=routes,
        topology=topo,
        vpn_spaces=tuple(vpn.vpn_spaces),
        vpn_item_ids_by_space=tuple(vpn.vpn_item_ids_by_space),
        options=opts,
    )

    raw_items = sort_items_deterministically(
        (
            *topo.items,
            *objs.items,
            *svcs.items,
            *scheds.items,
            *routes.items,
            *nat.items,
            *vpn.items,
            *rec.policy_items,
        )
    )
    pol_decisions = tuple(d for d in pols.decisions if d.decision_id not in rec.cleared_decision_ids)
    raw_decs = (
        *scope_decs,
        *req_check.decisions,
        *topo.decisions,
        *objs.decisions,
        *svcs.decisions,
        *scheds.decisions,
        *routes.decisions,
        *nat.decisions,
        *vpn.decisions,
        *pol_decisions,
        *rec.decisions,
    )

    ordered_items = assign_offline_rule_order(raw_items)
    safe_items, final_decs = resolve_safety_fixed_point(ordered_items, raw_decs)
    dedup_decs = tuple({d.decision_id: d for d in final_decs}.values())

    findings = list(scope.issues)
    findings.extend(req_check.blockers)
    if getattr(source, "parse_errors", None):
        findings.append(f"Source ASA config has {len(source.parse_errors)} parse error(s); verify completeness.")

    blockers = tuple(dict.fromkeys(req_check.blockers))
    plan = ASAFGMigrationPlan(
        target_vdom=opts.target_vdom,
        vdom_mode=opts.vdom_mode,
        scope=scope,
        items=safe_items,
        decisions=dedup_decs,
        findings=tuple(dict.fromkeys(findings)),
        object_mapping=naming.mapping_pairs(),
        egress_proofs=tuple(rec.recomputed_egress_proofs or pols.egress_proofs),
        nat_precedence=tuple(nat.precedence_table),
        reconciliation_notes=tuple(rec.notes),
        target_requirements=req_check.to_dict(),
        deployment_ready=False,
        deployment_blockers=blockers,
    )
    return finalize_deterministic_plan(plan)


class CiscoASAToFortiGatePlanner:
    """PairMigrationPlanner implementation for Cisco ASA -> FortiGate (7.4.6)."""

    source_vendor = "cisco_asa"
    target_vendor = "fortigate"

    def plan(
        self,
        source: Any,
        derived: Any,
        options: ASAFGMigrationOptions | dict[str, Any] | None = None,
        *,
        planning_scope: str = "full",
    ) -> ASAFGMigrationPlan:
        return plan_migration(
            source,
            derived,
            options,
            planning_scope=planning_scope,
        )
