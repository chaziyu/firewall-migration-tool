"""Source-only offline preparation and generation workflow for Cisco ASA -> FortiGate (7.4.6)."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from typing import Any

from ...asa_offline import (
    build_draft_envelope,
    build_signed_artifact,
    describe_plan_items,
    generate_all_ready as _generate_all_ready,
    project_selected_plan,
    validate_planning_scope,
    validate_selection,
    verify_artifact,
    write_artifact_files,
)
from ..converter import plan_migration
from ..design.deterministic import finalize_deterministic_plan
from ..options import ASAFGMigrationOptions
from ..rendering.cli_writer import render_fortigate_cli
from ..reporting.coverage import build_coverage_report
from ..reporting.decisions import build_decisions_document
from ..validation.ordering import validate_ordering
from ..validation.references import validate_references
from ..validation.schema import validate_schema

PAIR = {
    "pair_id": "cisco_asa_to_fortigate",
    "source_vendor": "cisco_asa",
    "target_vendor": "fortigate",
    "target_version": "7.4.6",
}
OUTPUT_FILENAME = "fortigate_config.conf"


def _coerce_options(options: ASAFGMigrationOptions | dict[str, Any] | None) -> ASAFGMigrationOptions:
    if isinstance(options, ASAFGMigrationOptions):
        return options
    if options is None:
        return ASAFGMigrationOptions()
    if isinstance(options, dict):
        try:
            return ASAFGMigrationOptions(**options)
        except TypeError as exc:
            raise ValueError("Invalid Cisco ASA to FortiGate options") from exc
    raise ValueError("Invalid Cisco ASA to FortiGate options")


def _extract_interface_suggestions(analysis: Any, selected_context: str | None) -> dict[str, Any]:
    config = getattr(analysis, "config", analysis)
    interfaces = []
    for iface in getattr(config, "interfaces", ()) or ():
        ctx = getattr(iface, "source_context", None) or getattr(iface, "source_attributes", {}).get("source_context")
        if selected_context is not None and ctx != selected_context:
            continue
        nameif = getattr(iface, "nameif", None)
        name = getattr(iface, "name", None)
        if nameif or name:
            interfaces.append(
                {
                    "name": name or "",
                    "nameif": nameif or "",
                    "security_level": getattr(iface, "security_level", None),
                }
            )
    return {"interfaces": interfaces}


def prepare_design(
    analysis: Any,
    options: ASAFGMigrationOptions | dict[str, Any] | None,
    source_digest: str,
    *,
    planning_scope: str = "full",
) -> dict[str, Any]:
    if not isinstance(source_digest, str) or not source_digest:
        raise ValueError("Source identity is required")
    scope_name = validate_planning_scope(planning_scope)
    requested = _coerce_options(options)
    source = getattr(analysis, "config", analysis)
    derived = getattr(analysis, "derived", None)

    plan = plan_migration(source, derived, requested, planning_scope=scope_name)
    schema_errs = validate_schema(plan)
    ref_errs = validate_references(plan)
    order_errs = validate_ordering(plan)
    all_errs = [*schema_errs, *ref_errs, *order_errs]
    if all_errs:
        plan = replace(
            plan,
            deployment_ready=False,
            deployment_blockers=tuple(dict.fromkeys((*plan.deployment_blockers, *all_errs))),
        )
        plan = finalize_deterministic_plan(plan)

    configuration = describe_plan_items(plan, target_scope_attr="target_vdom")
    coverage = build_coverage_report(plan)
    validation_errors = {
        "schema_errors": schema_errs,
        "reference_errors": ref_errs,
        "ordering_errors": order_errs,
    }
    suggestions = _extract_interface_suggestions(
        analysis,
        plan.scope.selected_context if plan.scope else requested.source_context,
    )
    draft = build_draft_envelope(
        pair=PAIR,
        source_digest=source_digest,
        planning_scope=scope_name,
        requested_options=requested.to_dict(),
        resolved_options=requested.to_dict(),
        plan=plan,
        configuration=configuration,
        validation_errors=validation_errors,
        coverage=coverage,
        suggestions=suggestions,
    )
    return {"draft": draft, "_plan": plan, "_options": requested}


def _build_report(plan: Any, *, command_sha256: str, command_count: int, planning_scope: str, selected_count: int, total_count: int) -> dict[str, Any]:
    return {
        "target_vdom": plan.target_vdom,
        "vdom_mode": plan.vdom_mode,
        "plan_digest": plan.plan_digest,
        "deployment_ready": False,
        "scope": plan.scope.to_dict() if plan.scope else None,
        "target_requirements": plan.target_requirements,
        "decisions": build_decisions_document(plan),
        "coverage": build_coverage_report(plan),
        "findings": list(plan.findings),
        "object_mapping": dict(plan.object_mapping),
        "egress_proofs": list(plan.egress_proofs),
        "nat_precedence": list(plan.nat_precedence),
        "reconciliation_notes": list(plan.reconciliation_notes),
        "selected_count": selected_count,
        "total_plan_items": total_count,
        "planning_scope": planning_scope,
        "command_sha256": command_sha256,
        "command_count": command_count,
        "device_integration_status": "DEVICE_INTEGRATION_NOT_RUN",
    }


def generate_design(
    prepared: dict[str, Any],
    source_digest: str,
    draft_digest: str | None,
    selected_groups: Any,
) -> dict[str, Any]:
    draft = prepared["draft"]
    plan = prepared["_plan"]
    selected = validate_selection(
        draft,
        pair=PAIR,
        source_digest=source_digest,
        draft_digest=draft_digest,
        selected_groups=selected_groups,
    )
    projected = project_selected_plan(plan, selected)
    # Revalidate projected selection for missing references and ordering.
    ref_errs = validate_references(projected)
    order_errs = validate_ordering(projected)
    if ref_errs or order_errs:
        raise ValueError("Selected configuration failed reference or ordering validation")

    commands, cmd_sha = render_fortigate_cli(projected, mode="candidate")
    total_ready = sum(
        1 for row in draft["configuration"]
        if row["render_disposition"] in {"CREATE", "CONFIGURE"} and not row["blockers"]
    )
    is_partial = draft["planning_scope"] != "full" or len(selected) < total_ready or any(
        row["render_disposition"] == "BLOCK" for row in draft["configuration"]
    )
    report = _build_report(
        plan,
        command_sha256=cmd_sha,
        command_count=len(commands),
        planning_scope=draft["planning_scope"],
        selected_count=len(selected),
        total_count=len(draft["configuration"]),
    )
    return build_signed_artifact(
        pair=PAIR,
        source_digest=source_digest,
        draft_digest=draft["digest"],
        planning_scope=draft["planning_scope"],
        selected_groups=list(selected_groups),
        commands=commands,
        report=report,
        is_partial=is_partial,
    )


def _build_empty_artifact(prepared: dict[str, Any], source_digest: str, draft_digest: str) -> dict[str, Any]:
    draft = prepared["draft"]
    plan = prepared["_plan"]
    report = _build_report(
        plan,
        command_sha256="",
        command_count=0,
        planning_scope=draft["planning_scope"],
        selected_count=0,
        total_count=len(draft["configuration"]),
    )
    return build_signed_artifact(
        pair=PAIR,
        source_digest=source_digest,
        draft_digest=draft_digest,
        planning_scope=draft["planning_scope"],
        selected_groups=[],
        commands=(),
        report=report,
        is_partial=True,
    )


def generate_all_ready(prepared: dict[str, Any], source_digest: str) -> dict[str, Any]:
    return _generate_all_ready(
        prepared,
        source_digest,
        generate_design=generate_design,
        pair=PAIR,
        build_empty=_build_empty_artifact,
    )


def verify_export_artifact(artifact: Any) -> dict[str, Any]:
    return verify_artifact(artifact, pair=PAIR)


def write_files(artifact: dict[str, Any], output: str | Path) -> Path:
    return write_artifact_files(artifact, output, pair=PAIR, filename=OUTPUT_FILENAME)
