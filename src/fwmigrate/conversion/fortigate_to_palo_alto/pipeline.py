"""Authoritative FortiGate to PAN-OS migration orchestration.

This module is intentionally pair-specific. It composes existing source, decision,
planning, target-validation, and rendering components without introducing a
vendor-neutral migration model.
"""

from dataclasses import asdict, dataclass, replace
from typing import Any

from .artifact_status import classify_artifact_status
from .coverage import build_migration_coverage
from .decisions import (
    PANDecisionMode,
    PANDecisionReviewState,
    PANMigrationDecision,
    PANMigrationDecisionSet,
    build_decision_set,
    make_decision_key,
)
from .options import PANMigrationOptions
from .plan_dependencies import PANPlanDependencyIndex, build_plan_dependency_index, policy_order_predecessors
from .planner import FortiGateToPaloAltoPlanner
from .rendering.renderer import PANSetRenderer, RenderedMigration
from .requirements import build_mapping_requirements
from .recommendations.support_guidance import build_support_guidance
from .target.evidence import reconcile_target_evidence
from .target.object_reuse import classify_target_object_reuse
from .target.plan_validation import assess_target_plan, validate_target_plan
from .target.suggestions import suggest_from_target
from .target.validation import validate_against_target
from .validation import MigrationValidationResult


@dataclass(frozen=True, slots=True)
class PANMigrationPipelineResult:
    requirements: dict
    decisions: PANMigrationDecisionSet
    options: PANMigrationOptions
    plan: Any
    validation: MigrationValidationResult
    target_findings: tuple
    target_warnings: dict
    target_object_reuse: tuple
    target_plan_findings: tuple
    dependency_index: PANPlanDependencyIndex
    dispositions: dict
    render_blockers: dict
    coverage: dict
    support_guidance: tuple
    invalidated_target_decisions: tuple[dict, ...]
    unresolved_decisions: tuple[PANMigrationDecision, ...]
    rendered: RenderedMigration
    artifact_status: str


def apply_explicit_options(config, decisions: PANMigrationDecisionSet,
                           options: PANMigrationOptions | dict | None) -> PANMigrationDecisionSet:
    """Apply explicit engineer mappings as confirmed decisions.

    Valid optional mappings are preserved as pair-specific decisions so existing CLI and
    API mapping documents remain backward compatible. No source or target value
    is inferred here.
    """
    if options is None:
        return decisions
    if isinstance(options, dict):
        options = PANMigrationOptions(**options)
    if not isinstance(options, PANMigrationOptions):
        raise TypeError("options must be PANMigrationOptions, a mapping, or null")

    # Settings and service renames are not explicit topology mappings.
    if not (options.vdoms or options.interfaces or options.zones):
        return decisions

    by_key = {item.key: item for item in decisions.decisions}
    zones = {(item.vdom or "root", item.name) for item in getattr(config, "zones", ()) if item.name}
    interfaces = {(item.vdom or "root", item.name) for item in getattr(config, "interfaces", ()) if item.name}
    source_vdoms = {item.vdom or "root" for values in vars(config).values() if isinstance(values, (list, tuple))
                    for item in values if hasattr(item, "vdom")}
    if not source_vdoms:
        source_vdoms.add("root")
    # Required identities can originate in explicit references in partial source input.
    requirements = build_mapping_requirements(config, object(), include_configuration=True)
    required_keys = {make_decision_key(item["source_vdom"], item["kind"], item["source_name"], field)
                     for item in requirements["interfaces"] for field in item["requires"]}

    def confirm(vdom: str, kind: str, name: str, field: str, value: str | None) -> None:
        if value is None:
            return
        key = make_decision_key(vdom, kind, name, field)
        valid = ((vdom in source_vdoms and name == vdom) if kind == "vdom" else
                 (vdom, name) in (zones if kind == "zone" else interfaces) or key in required_keys)
        if not valid:
            raise ValueError(f"Invalid source mapping identity: {vdom!r} / {kind} / {name!r}")
        old = by_key.get(key)
        if old is None:
            old = PANMigrationDecision(vdom, kind, name, field, mode=PANDecisionMode.REQUIRED)
        by_key[key] = replace(
            old,
            value=value,
            review_state=PANDecisionReviewState.CONFIRMED,
            evidence_source="ENGINEER",
            evidence_type="EXPLICIT_MAPPING",
            evidence_value=value,
            target_object=value,
            evidence_target_digest=None,
            evidence_target_device=None,
            approved_operation=old.approved_operation if old.value == value else None,
            approval_context=old.approval_context if old.value == value else None,
        )

    for vdom, mapping in options.vdoms.items():
        for field, value in asdict(mapping).items():
            confirm(vdom, "vdom", vdom, field, value)

    for vdom, mappings in options.interfaces.items():
        for name, mapping in mappings.items():
            for field, value in asdict(mapping).items():
                kind = (
                    "zone"
                    if field == "target_zone"
                    and (vdom, name) in zones
                    and (vdom, name) not in interfaces
                    else "interface"
                )
                confirm(vdom, kind, name, field, value)

    for vdom, mappings in (options.zones or {}).items():
        for name, mapping in mappings.items():
            confirm(vdom, "zone", name, "target_zone", mapping.target_zone)

    return PANMigrationDecisionSet(tuple(sorted(by_key.values(), key=lambda item: item.key)))


def _matches_prepared_selection(retained, current, options, approved_item_keys):
    """An approved subset must preserve the reviewed plan and every prerequisite."""
    prepared_options = retained.prepared_options
    if (prepared_options is None or retained.prepared_validation is None
            or retained.prepared_validation.plan is not retained.prepared_plan
            or prepared_options.service_names != options.service_names
            or prepared_options.conversion_settings != options.conversion_settings
            or not approved_item_keys <= retained.prepared_ready_keys):
        return False
    proposed = dict(retained.prepared_mapping_values)
    actual = {item.key: item.value for item in current.decisions}
    if actual.keys() != proposed.keys() or any(value is not None and proposed[key] != value
                                             for key, value in actual.items()):
        return False
    selected = {"item:" + key for key in approved_item_keys}
    selected.update(item.key for item in current.decisions if item.value and
                    (item.review_state is PANDecisionReviewState.CONFIRMED or item.mode is PANDecisionMode.AUTO))
    for row in retained.decisions:
        if row.decision_key in selected and (row.status != "READY" or not set(row.dependencies) <= selected):
            return False
    return all(set(row["dependencies"]) <= selected for row in retained.configuration
               if row.get("item_key") in approved_item_keys)


def run_migration_pipeline(
    source,
    derived,
    *,
    decisions: PANMigrationDecisionSet | None = None,
    options: PANMigrationOptions | dict | None = None,
    target=None,
    target_device: str | None = None,
    target_evidence=None,
    source_digest: str | None = None,
    planner: FortiGateToPaloAltoPlanner | None = None,
    target_object_reuse_classifier=None,
    approved_item_keys=None,
    workflow_mode: str = "DESTINATION_AWARE",
    include_interface_zones: bool = False,
    source_inventory=None,
    _prepared_plan=None,
    _trusted_prepared_decisions=False,
) -> PANMigrationPipelineResult:
    """Run the complete supported FortiGate -> PAN-OS planning pipeline.

    Suggestions remain unconfirmed; only explicit mappings or approved decisions
    may provide planner inputs. Rebuild final options to prevent stale mappings.
    CLI exports may request interface-backed zones from those final mappings;
    this does not grant web design approval or enable other configuration items.
    """
    if workflow_mode not in {"OFFLINE_EXPORT", "DESTINATION_AWARE"}:
        raise ValueError("Invalid migration workflow mode")
    if workflow_mode == "OFFLINE_EXPORT" and (target is not None or target_device or target_evidence):
        raise ValueError("Offline export cannot use destination evidence")
    from .plan_dependencies import item_key
    settings = options.conversion_settings if isinstance(options, PANMigrationOptions) else (options or {}).get('conversion_settings', {})
    planning_scope = settings.get('planning_scope', 'full')
    if planning_scope != 'full' and workflow_mode != 'OFFLINE_EXPORT':
        raise ValueError('Early selective planning requires offline export')
    retained = (_prepared_plan if workflow_mode == 'OFFLINE_EXPORT' and approved_item_keys is not None
                and _prepared_plan is not None and _prepared_plan.context.get('source_digest') == source_digest
                and _prepared_plan.context.get('conversion_settings', {}) == settings else None)
    requirements = (retained.prepared_requirements if retained is not None and retained.prepared_requirements is not None
                    else build_mapping_requirements(source, derived, include_configuration=approved_item_keys is not None, planning_scope=planning_scope))
    # Rebuild from current requirements so stale decision documents cannot keep
    # obsolete pending mappings alive. Confirmed values for still-relevant keys
    # are carried forward by build_decision_set.
    if _trusted_prepared_decisions:
        if retained is None or decisions is None:
            raise ValueError("Trusted offline decisions require the retained review")
        # The application has just approved these exact decisions against the
        # authoritative retained draft. Do not rebuild their requirements.
        current, invalidated_target_decisions = decisions, ()
    else:
        current = build_decision_set(source, derived, requirements, decisions)
        current, invalidated_target_decisions = reconcile_target_evidence(
            current,
            target_evidence,
        )
        current = apply_explicit_options(source, current, options)

    target_warnings = {}
    if target is not None and target_device:
        current, target_warnings = suggest_from_target(source, current, target, target_device)

    # All target validation and planning use the same final decisions.
    # The retained offline review has already checked all proposed mappings.
    # A dependency-closed READY subset cannot introduce a mapping conflict.
    target_findings = () if _trusted_prepared_decisions else validate_against_target(source, current, target, target_device)
    final_options = current.to_options()
    if options is not None:
        final_options = replace(final_options, service_names=(options.service_names
            if isinstance(options, PANMigrationOptions) else options.get("service_names", {})),
            conversion_settings=(options.conversion_settings if isinstance(options, PANMigrationOptions) else options.get('conversion_settings', {})))
    actual_planner = planner or FortiGateToPaloAltoPlanner()
    reuse_prepared = (retained is not None
                      and _matches_prepared_selection(retained, current, final_options, approved_item_keys))
    if _trusted_prepared_decisions and not reuse_prepared:
        raise ValueError("Approved selection no longer matches the reviewed plan")
    if reuse_prepared:
        plan = retained.prepared_plan
    else:
        plan = actual_planner.plan(source, derived, options=final_options,
                                   requirements=requirements,
                                   **({"include_configuration": True} if approved_item_keys is not None else {}),
                                   **({"source_inventory": source_inventory} if source_inventory is not None else {}),
                                   **({"include_interface_zones": True} if include_interface_zones else {}))
        from .planning.naming import allocate_plan_names
        named_plan = allocate_plan_names(plan, target, target_device, final_options.service_names)
        plan = named_plan if approved_item_keys is not None else replace(plan, static_routes=named_plan.static_routes,
            addresses=tuple(named if item.source_kind == 'address6' else item for item, named in zip(plan.addresses, named_plan.addresses)),
            address_groups=tuple(named if item.source_kind == 'address_group6' else item for item, named in zip(plan.address_groups, named_plan.address_groups)))
        from .target.profile import bind_vip_external_zones
        plan = bind_vip_external_zones(plan, final_options.conversion_settings, target, target_device)

    reuse_classifier = target_object_reuse_classifier or classify_target_object_reuse
    if workflow_mode == "OFFLINE_EXPORT":
        target_object_reuse = ()
    elif any(item.approved_operation == "CONFIGURE" for item in current.decisions):
        target_object_reuse = reuse_classifier(plan, target, target_device, allow_additive=True)
    else:
        target_object_reuse = reuse_classifier(plan, target, target_device)
    predecessors = retained.prepared_predecessors if reuse_prepared else policy_order_predecessors(plan)
    dependencies = (retained.prepared_index if reuse_prepared and retained.prepared_index is not None else
                    build_plan_dependency_index(plan, current, predecessors=predecessors))
    if _trusted_prepared_decisions:
        target_plan_findings = ()
        # Copy before applying selection-specific blocks; the retained review
        # must remain reusable for a different selection.
        dispositions = dict(retained.prepared_dispositions)
        render_blockers = {key: list(reasons) for key, reasons in retained.prepared_blockers.items()}
    else:
        target_plan_findings = validate_target_plan(
            plan, target_object_reuse, target_findings, current, dependencies
        )
        dispositions, render_blockers = assess_target_plan(
            plan, target_object_reuse, target_findings, current, dependencies
        )
    if approved_item_keys is not None:
        from .target.plan_validation import PANRenderDisposition, _items
        from .plan_dependencies import expand_plan_dependents
        unapproved = [item_key(item) for item in _items(plan) if item_key(item) not in approved_item_keys]
        for key in expand_plan_dependents(dependencies, unapproved):
            dispositions[key] = PANRenderDisposition.BLOCK
            render_blockers.setdefault(key, []).append("DESIGN_GROUP_NOT_APPROVED")
    from .planning.vpn import represented_vpn_sources
    rendered, validation = PANSetRenderer()._render_with_validation(
        plan,
        predecessors=predecessors,
        _prepared_validation=retained.prepared_validation if reuse_prepared else None,
        dispositions=dispositions,
        render_blockers=render_blockers,
        decision_keys=dependencies.decision_keys_by_item,
        configure_paths={item_key(item): row.get("configure_paths", ()) for item in
            (*plan.interfaces, *plan.zones) for row in target_object_reuse
            if row.get("family") == item.source_object_type and row.get("source_vdom") == (item.source_vdom or "root")
            and row.get("source_kind") == item.source_kind and row.get("source_name") == item.source_name},
        virtual_router_names=tuple(item.value for item in current.decisions
            if item.target_field == "virtual_router" and item.approved_operation == "CREATE"
            and item.review_state is PANDecisionReviewState.CONFIRMED
            and not any(finding.decision_key == item.key and finding.severity == "error" for finding in target_findings)),
    )

    support_guidance = build_support_guidance(plan, validation, current, target_findings)
    from .coverage import represented_vip_groups
    satisfied_keys = frozenset(row['item_key'] for row in rendered.report['items'] if row['satisfied'])
    if reuse_prepared and retained.prepared_coverage is not None and retained.prepared_ready_keys == satisfied_keys:
        coverage = retained.prepared_coverage
    else:
        coverage = build_migration_coverage(source, plan=plan, options=final_options,
            source_inventory=source_inventory, scoped_only=workflow_mode == 'OFFLINE_EXPORT',
            planned_vpn_sources=represented_vpn_sources(plan),
            planned_vip_groups=represented_vip_groups(source, plan, satisfied_keys) if planning_scope == 'full' else ())
    unresolved = tuple(
        item
        for item in current.decisions
        if item.mode not in {PANDecisionMode.AUTO, PANDecisionMode.UNSUPPORTED}
        and item.review_state is not PANDecisionReviewState.CONFIRMED
    )
    status = classify_artifact_status(
        rendered,
        pending_mapping_issues=unresolved,
        coverage=coverage,
    ).value
    rendered = replace(rendered, report={
        **rendered.report,
        'source_effective_values': [asdict(row) for row in getattr(derived, 'effective_values', ())],
        "plan_status": status,
        "workflow_mode": workflow_mode,
        "unresolved_required_decisions": len(unresolved),
        "invalidated_target_decisions": list(invalidated_target_decisions),
        "coverage": coverage,
    })
    return PANMigrationPipelineResult(
        requirements=requirements,
        decisions=current,
        options=final_options,
        plan=plan,
        validation=validation,
        target_findings=target_findings,
        target_warnings=target_warnings,
        target_object_reuse=target_object_reuse,
        target_plan_findings=target_plan_findings,
        dependency_index=dependencies,
        dispositions=dispositions,
        render_blockers=render_blockers,
        coverage=coverage,
        support_guidance=support_guidance,
        invalidated_target_decisions=invalidated_target_decisions,
        unresolved_decisions=unresolved,
        rendered=rendered,
        artifact_status=status,
    )


__all__ = [
    "PANMigrationPipelineResult",
    "apply_explicit_options",
    "run_migration_pipeline",
]
