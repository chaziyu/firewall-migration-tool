"""Multi-pass Orchestrator & PairMigrationPlanner for Cisco ASA -> Palo Alto PAN-OS 11.1."""

from __future__ import annotations

from dataclasses import replace
from typing import Any

from .design.deterministic import finalize_deterministic_plan, sort_items_deterministically
from .design.safety_validation import evaluate_deployment_readiness, resolve_safety_fixed_point
from .models import ASAPAConversionResult, ASAPAMigrationPlan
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
from .rendering.set_writer import render_pan_set
from .reporting.migration_report import build_coverage_report, build_migration_report
from .target.comparison import compare_items_with_target
from .target.requirements import verify_target_requirements
from .target.snapshot import build_pan_target_snapshot, canonical_pan_fingerprint
from .validation.references import validate_references_and_ordering
from .validation.schema import validate_schema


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
    target_snapshot: Any | None = None,
    target_digest: str | None = None,
) -> ASAPAMigrationPlan:
    opts = _coerce_options(options)
    snap = build_pan_target_snapshot(target_snapshot, target_digest=target_digest)
    scoped, scope, scope_decs = resolve_source_scope(source, derived, opts)
    req_check = verify_target_requirements(opts, snap)

    if scoped is None or scope.blocked:
        base = ASAPAMigrationPlan(
            target_vsys=opts.target_vsys,
            virtual_router=opts.virtual_router,
            scope=scope,
            items=(),
            decisions=(*scope_decs, *req_check.decisions),
            findings=scope.issues,
            target_requirements=req_check.to_dict(),
        )
        base = evaluate_deployment_readiness(base)
        return finalize_deterministic_plan(base)

    naming = DeterministicNamingRegistry(opts.target_vsys, rename_on_conflict=opts.rename_on_conflict)
    if snap is not None:
        for sec, ns in (
            ("address", "address"),
            ("address-group", "address"),
            ("service", "service"),
            ("service-group", "service"),
            ("schedule", "schedule"),
            ("zone", "zone"),
        ):
            for obj in snap.objects_in(sec, opts.target_vsys):
                if obj.name:
                    naming.register_existing_target_object(ns, obj.name, canonical_pan_fingerprint(sec, obj.values))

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
    compared_items, cmp_decs = compare_items_with_target(raw_items, snap, opts)
    safe_items, final_decs = resolve_safety_fixed_point(compared_items, (*raw_decs, *cmp_decs))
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
    )
    plan = evaluate_deployment_readiness(plan)
    return finalize_deterministic_plan(plan)


def convert(
    analysis: Any,
    options: ASAPAMigrationOptions | dict[str, Any] | None = None,
    target_snapshot: Any | None = None,
    *,
    target_digest: str | None = None,
) -> ASAPAConversionResult:
    source = getattr(analysis, "config", analysis)
    derived = getattr(analysis, "derived", None)
    plan = plan_migration(source, derived, options, target_snapshot=target_snapshot, target_digest=target_digest)

    schema_errs = validate_schema(plan)
    ref_errs, order_errs = validate_references_and_ordering(plan)
    if schema_errs or ref_errs or order_errs:
        plan = replace(plan, deployment_ready=False, deployment_blockers=tuple(dict.fromkeys((*plan.deployment_blockers, *schema_errs, *ref_errs, *order_errs))))
        plan = finalize_deterministic_plan(plan)

    cand_cmds, cand_sha = render_pan_set(plan, mode="candidate")
    dep_cmds, dep_sha_raw = render_pan_set(plan, mode="deployable")
    dep_sha = dep_sha_raw if dep_cmds else None

    val_report = {
        "schema_errors": schema_errs,
        "reference_errors": ref_errs,
        "ordering_errors": order_errs,
        "passed": not (schema_errs or ref_errs or order_errs),
        "deployment_ready": plan.deployment_ready,
        "deployment_blockers": list(plan.deployment_blockers),
    }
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
    manifest = {
        "pair": "cisco_asa_to_palo_alto",
        "target_version": plan.target_version,
        "target_vsys": plan.target_vsys,
        "virtual_router": plan.virtual_router,
        "plan_digest": plan.plan_digest,
        "deployment_ready": plan.deployment_ready,
        "live_deployment_supported": False,
        "blockers": list(plan.deployment_blockers),
        "artifacts": {
            "candidate_config": {"filename": "candidate_config.set", "sha256": cand_sha},
            "deployable_config": {"filename": "deployable_config.set", "sha256": dep_sha} if dep_sha else None,
        },
    }
    return ASAPAConversionResult(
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


class CiscoASAToPaloAltoPlanner:
    source_vendor = "cisco_asa"
    target_vendor = "palo_alto"

    def plan(
        self,
        source: Any,
        derived: Any,
        options: ASAPAMigrationOptions | dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> ASAPAMigrationPlan:
        return plan_migration(
            source,
            derived,
            options,
            target_snapshot=kwargs.get("target_snapshot"),
            target_digest=kwargs.get("target_digest"),
        )
