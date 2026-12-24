"""Multi-pass Orchestrator & PairMigrationPlanner for Cisco ASA -> FortiGate (7.4.6)."""

from __future__ import annotations

from dataclasses import replace
from typing import Any

from .design.deterministic import finalize_deterministic_plan, sort_items_deterministically
from .design.safety_validation import evaluate_deployment_readiness, resolve_safety_fixed_point
from .models import ASAFGConversionResult, ASAFGMigrationPlan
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
from .rendering.cli_writer import render_fortigate_cli
from .reporting.coverage import build_coverage_report
from .reporting.migration_report import (
    build_deployment_manifest,
    build_migration_report,
    build_validation_report,
)
from .target.comparison import compare_items_with_target
from .target.requirements import verify_target_requirements
from .target.rule_order import validate_target_rule_ordering
from .target.snapshot import build_target_snapshot
from .validation.ordering import validate_ordering
from .validation.references import validate_references
from .validation.schema import validate_schema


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
    target_snapshot: Any | None = None,
    target_digest: str | None = None,
) -> ASAFGMigrationPlan:
    """Execute multi-pass planning, reconciliation, target comparison, and safety validation."""
    opts = _coerce_options(options)
    snap = build_target_snapshot(target_snapshot, target_digest=target_digest)

    scoped, scope, scope_decs = resolve_source_scope(source, derived, opts)
    requires_central_nat = bool(scoped and scoped.nat_rules)
    req_check = verify_target_requirements(opts, snap, requires_central_nat=requires_central_nat)

    if scoped is None or scope.blocked:
        base = ASAFGMigrationPlan(
            target_vdom=opts.target_vdom,
            vdom_mode=opts.vdom_mode,
            scope=scope,
            items=(),
            decisions=(*scope_decs, *req_check.decisions),
            findings=scope.issues,
            target_requirements=req_check.to_dict(),
        )
        base = evaluate_deployment_readiness(base)
        return finalize_deterministic_plan(base)

    naming = DeterministicNamingRegistry(opts.target_vdom, rename_on_conflict=opts.rename_on_conflict)
    if snap is not None:
        from .target.snapshot import canonical_semantic_fingerprint, canonical_tokens

        for sec, ns in (
            ("firewall address", "firewall_address"),
            ("firewall address6", "firewall_address6"),
            ("firewall addrgrp", "firewall_address"),
            ("firewall addrgrp6", "firewall_address6"),
            ("firewall service custom", "firewall_service"),
            ("firewall service group", "firewall_service"),
            ("firewall schedule onetime", "firewall_schedule"),
            ("firewall schedule recurring", "firewall_schedule"),
            ("firewall schedule group", "firewall_schedule"),
            ("firewall vip", "firewall_address"),
            ("firewall ippool", "firewall_ippool"),
        ):
            for obj in snap.objects_in(sec, opts.target_vdom, include_global=True):
                if obj.name:
                    fp = canonical_semantic_fingerprint(sec, {k: canonical_tokens(k, v) for k, v in obj.values.items()})
                    naming.register_existing_target_object(ns, obj.name, fp)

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

    compared_items, cmp_decs = compare_items_with_target(raw_items, snap, opts)
    ordered_items, _, order_decs = validate_target_rule_ordering(compared_items, snap, opts.target_vdom)
    safe_items, final_decs = resolve_safety_fixed_point(ordered_items, (*raw_decs, *cmp_decs, *order_decs))

    # Deduplicate decisions deterministically by decision_id
    dedup_decs = tuple({d.decision_id: d for d in final_decs}.values())

    findings: list[str] = list(scope.issues)
    if req_check.blockers:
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
        egress_proofs=tuple(rec.recomputed_egress_proofs or pols.egress_proofs),
        nat_precedence=tuple(nat.precedence_table),
        reconciliation_notes=tuple(rec.notes),
        target_requirements=req_check.to_dict(),
    )
    plan = evaluate_deployment_readiness(plan)
    return finalize_deterministic_plan(plan)


def convert(
    analysis: Any,
    options: ASAFGMigrationOptions | dict[str, Any] | None = None,
    target_snapshot: Any | None = None,
    *,
    target_digest: str | None = None,
) -> ASAFGConversionResult:
    """Full conversion entry point accepting ASASourceResult (or compatible analysis)."""
    source = getattr(analysis, "config", analysis)
    derived = getattr(analysis, "derived", None)
    plan = plan_migration(source, derived, options, target_snapshot=target_snapshot, target_digest=target_digest)

    schema_errs = validate_schema(plan)
    ref_errs = validate_references(plan)
    order_errs = validate_ordering(plan)
    if schema_errs or ref_errs or order_errs:
        extra_blockers = (*plan.deployment_blockers, *schema_errs, *ref_errs, *order_errs)
        plan = replace(plan, deployment_ready=False, deployment_blockers=tuple(dict.fromkeys(extra_blockers)))
        plan = finalize_deterministic_plan(plan)

    cand_cmds, cand_sha = render_fortigate_cli(plan, mode="candidate")
    dep_cmds, dep_sha_raw = render_fortigate_cli(plan, mode="deployable")
    dep_sha = dep_sha_raw if dep_cmds else None

    val_report = build_validation_report(plan, schema_errs, ref_errs, order_errs)
    cov_report = build_coverage_report(plan)
    mig_report = build_migration_report(
        plan,
        validation_report=val_report,
        coverage_report=cov_report,
        candidate_sha256=cand_sha,
        deployable_sha256=dep_sha,
        candidate_count=len(cand_cmds),
        deployable_count=len(dep_cmds),
    )
    manifest = build_deployment_manifest(plan, candidate_sha256=cand_sha, deployable_sha256=dep_sha)

    return ASAFGConversionResult(
        plan=plan,
        candidate_commands=cand_cmds,
        deployable_commands=dep_cmds,
        migration_report=mig_report,
        validation_report=val_report,
        coverage_report=cov_report,
        deployment_manifest=manifest,
        candidate_sha256=cand_sha,
        deployable_sha256=dep_sha,
    )


class CiscoASAToFortiGatePlanner:
    """PairMigrationPlanner implementation for Cisco ASA -> FortiGate (7.4.6)."""

    source_vendor = "cisco_asa"
    target_vendor = "fortigate"

    def plan(
        self,
        source: Any,
        derived: Any,
        options: ASAFGMigrationOptions | dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> ASAFGMigrationPlan:
        return plan_migration(
            source,
            derived,
            options,
            target_snapshot=kwargs.get("target_snapshot"),
            target_digest=kwargs.get("target_digest"),
        )
