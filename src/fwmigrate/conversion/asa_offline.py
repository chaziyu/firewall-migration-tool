"""Shared source-only draft, selection, and signed artifact helpers for Cisco ASA pairs.

This module owns only deterministic draft identity, selection validation, dependency
closure checks, and HMAC-signed artifact verification shared by
`cisco_asa_to_fortigate` and `cisco_asa_to_palo_alto`. Typed options, planners,
validators, and CLI renderers stay inside each pair package.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from typing import Any, Callable

from .artifact import (
    DEFAULT_ARTIFACT_TTL as ARTIFACT_TTL,
    build_signed_artifact as _build_signed_artifact,
    canonical_digest,
    command_text as _command_text,
    verify_artifact as _verify_artifact,
    write_artifact_files as _write_artifact_files,
)
from .offline import (
    READY_DISPOSITIONS as _READY_DISPOSITIONS,
    VALID_PLANNING_SCOPES as VALID_PLANNING_SCOPES,
    validate_planning_scope as validate_planning_scope,
    validate_selection_keys,
    verify_draft_identity,
)


def command_text(artifact: dict[str, Any]) -> str:
    return _command_text(artifact["commands"], trailing_newline=True)


def item_disposition(item: Any) -> str:
    planning = getattr(item.planning_status, "value", str(item.planning_status))
    action = getattr(item.target_action, "value", str(item.target_action))
    if planning != "supported":
        return "BLOCK"
    if not item.is_candidate_renderable:
        return "BLOCK"
    if action == "create":
        return "CREATE"
    if action == "configure":
        return "CONFIGURE"
    if action == "reuse":
        return "REUSE"
    return "OMIT"


def describe_plan_items(plan: Any, *, target_scope_attr: str) -> list[dict[str, Any]]:
    """Build compact, deterministic draft configuration rows keyed by PlannedItem.item_id."""
    blocked_decision_codes = {
        d.code for d in plan.decisions if d.severity == "blocker" and not d.resolved
    }
    warning_decision_codes = {
        d.code for d in plan.decisions if d.severity == "warning"
    }
    rows: list[dict[str, Any]] = []
    for item in plan.items:
        disposition = item_disposition(item)
        blockers: list[str] = []
        warnings: list[str] = []
        if disposition == "BLOCK":
            for code in item.decision_codes:
                if code in blocked_decision_codes or item.validation_status.value in {
                    "blocked",
                    "conflict",
                    "dependency_blocked",
                    "semantic_blocked",
                }:
                    blockers.append(code)
            if not blockers and item.reasons:
                blockers.append(item.validation_status.value.upper())
            if not blockers:
                blockers.append(item.planning_status.value.upper())
        for code in item.decision_codes:
            if code in warning_decision_codes and code not in blockers:
                warnings.append(code)
        meta = item.metadata_dict()
        if meta.get("missing_secret"):
            if "MANUAL_PSK_REQUIRED" not in warnings:
                warnings.append("MANUAL_PSK_REQUIRED")

        rows.append(
            {
                "key": item.item_id,
                "item_id": item.item_id,
                "family": item.family,
                "section": item.section,
                "source_references": list(item.source_references),
                "source_context": item.source_context,
                "target_name": item.target_name,
                "target_scope": getattr(item, target_scope_attr),
                "render_disposition": disposition,
                "planning_status": item.planning_status.value,
                "target_action": item.target_action.value,
                "validation_status": item.validation_status.value,
                "dependencies": list(item.dependencies),
                "semantic_dependencies": list(item.semantic_dependencies),
                "decision_codes": list(item.decision_codes),
                "reasons": list(item.reasons),
                "blockers": list(dict.fromkeys(blockers)),
                "warnings": list(dict.fromkeys(warnings)),
                "source_order": item.source_order,
                "missing_secret": bool(meta.get("missing_secret")),
            }
        )
    return rows


def build_draft_envelope(
    *,
    pair: dict[str, str],
    source_digest: str,
    planning_scope: str,
    requested_options: dict[str, Any],
    resolved_options: dict[str, Any],
    plan: Any,
    configuration: list[dict[str, Any]],
    validation_errors: dict[str, list[str]],
    coverage: dict[str, Any],
    suggestions: dict[str, Any] | None = None,
) -> dict[str, Any]:
    scope = plan.scope
    blocking_errors = [
        *validation_errors.get("schema_errors", []),
        *validation_errors.get("reference_errors", []),
        *validation_errors.get("ordering_errors", []),
    ]
    findings = [
        {"severity": "warning" if "parse error" in str(msg).lower() else "blocker", "message": str(msg), "blocking": "parse error" not in str(msg).lower()}
        for msg in plan.findings
    ]
    for err in blocking_errors:
        findings.append({"severity": "blocker", "message": str(err), "blocking": True})

    body: dict[str, Any] = {
        "envelope_type": pair["pair_id"] + "_draft_v2",
        **pair,
        "source_digest": source_digest,
        "planning_scope": planning_scope,
        "selected_context": scope.selected_context if scope else None,
        "available_contexts": list(scope.available_contexts) if scope else [],
        "source_mode": scope.mode if scope else "unknown",
        "scope_blocked": bool(scope.blocked) if scope else True,
        "requested_options": requested_options,
        "options": resolved_options,
        "configuration": configuration,
        "decisions": [d.to_dict() for d in plan.decisions],
        "findings": findings,
        "target_requirements": dict(plan.target_requirements),
        "validation": {
            **validation_errors,
            "passed": not blocking_errors,
        },
        "coverage": coverage,
        "plan_digest": plan.plan_digest,
        "workflow_mode": "OFFLINE_EXPORT",
        "destination_verified": False,
        "deployment_available": False,
    }
    if suggestions is not None:
        body["suggestions"] = suggestions
    return {**body, "digest": canonical_digest(body)}


def validate_selection(
    draft: dict[str, Any],
    *,
    pair: dict[str, str],
    source_digest: str,
    draft_digest: str | None,
    selected_groups: Any,
    allow_empty: bool = False,
) -> set[str]:
    """Validate draft identity, digest, uniqueness, readiness, and dependency closure."""
    rows = verify_draft_identity(
        draft,
        pair=pair,
        source_digest=source_digest,
        draft_digest=draft_digest,
    )

    if draft.get("scope_blocked") and not (allow_empty and selected_groups == []):
        raise ValueError("Blocking source scope issues must be resolved before generation")

    if any(isinstance(f, dict) and f.get("blocking") for f in draft.get("findings") or ()) and not (
        allow_empty and selected_groups == []
    ):
        raise ValueError("Blocking source findings must be resolved before generation")

    validation = draft.get("validation") or {}
    if not validation.get("passed", True) and not (allow_empty and selected_groups == []):
        raise ValueError("Blocking validation errors must be resolved before generation")

    return validate_selection_keys(
        rows,
        selected_groups,
        allow_empty=allow_empty,
        ready_dispositions=_READY_DISPOSITIONS,
        blockers_key="blockers",
        check_semantic_dependencies=True,
    )


def project_selected_plan(plan: Any, selected: set[str]) -> Any:
    """Project selected items while preserving original IDs, order, blockers, and metadata."""
    projected = tuple(item for item in plan.items if item.item_id in selected)
    return replace(plan, items=projected)


def build_signed_artifact(
    *,
    pair: dict[str, str],
    source_digest: str,
    draft_digest: str,
    planning_scope: str,
    selected_groups: list[str],
    commands: tuple[str, ...] | list[str],
    report: dict[str, Any],
    is_partial: bool,
) -> dict[str, Any]:
    cmd_list = list(commands)
    enriched_report = {
        **report,
        "plan_status": "PARTIAL" if is_partial else ("READY" if cmd_list else "EMPTY"),
        "verification": "Offline export. Destination collisions, hardware compatibility and licensing remain unverified.",
    }
    return _build_signed_artifact(
        pair=pair,
        source_digest=source_digest,
        draft_digest=draft_digest,
        planning_scope=planning_scope,
        selected_groups=selected_groups,
        commands=cmd_list,
        report=enriched_report,
        is_partial=is_partial,
        ttl_seconds=ARTIFACT_TTL,
        trailing_newline=True,
    )


def verify_artifact(artifact: Any, *, pair: dict[str, str]) -> dict[str, Any]:
    try:
        return _verify_artifact(
            artifact,
            pair=pair,
            envelope_type=pair["pair_id"] + "_artifact_v2",
            trailing_newline=True,
        )
    except ValueError as exc:
        if "envelope type" in str(exc).lower() or "pair metadata" in str(exc).lower():
            raise ValueError("A Cisco ASA offline artifact for this pair is required") from exc
        raise


def write_artifact_files(
    artifact: dict[str, Any],
    output: str | Path,
    *,
    pair: dict[str, str],
    filename: str,
) -> Path:
    return _write_artifact_files(
        artifact,
        output,
        pair=pair,
        filename=filename,
        envelope_type=pair["pair_id"] + "_artifact_v2",
        trailing_newline=True,
        partial_suffix=True,
    )


def extract_interface_suggestions(analysis: Any, selected_context: str | None) -> dict[str, Any]:
    """Project explicit ASA interface names and security levels for UI mapping."""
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


def build_empty_artifact(
    prepared: dict[str, Any],
    source_digest: str,
    draft_digest: str,
    *,
    pair: dict[str, str],
    build_report: Callable[..., dict[str, Any]],
) -> dict[str, Any]:
    """Build a signed empty partial artifact when no ready items can be generated."""
    draft = prepared["draft"]
    plan = prepared["_plan"]
    report = build_report(
        plan,
        command_sha256="",
        command_count=0,
        planning_scope=draft["planning_scope"],
        selected_count=0,
        total_count=len(draft["configuration"]),
    )
    return build_signed_artifact(
        pair=pair,
        source_digest=source_digest,
        draft_digest=draft_digest,
        planning_scope=draft["planning_scope"],
        selected_groups=[],
        commands=(),
        report=report,
        is_partial=True,
    )


def generate_all_ready(
    prepared: dict[str, Any],
    source_digest: str,
    *,
    generate_design: Callable[[dict[str, Any], str, str, list[str]], dict[str, Any]],
    pair: dict[str, str],
    build_empty: Callable[[dict[str, Any], str, str], dict[str, Any]],
) -> dict[str, Any]:
    draft = prepared["draft"]
    selected = [
        row["key"]
        for row in draft["configuration"]
        if row["render_disposition"] in _READY_DISPOSITIONS and not row["blockers"]
    ]
    can_generate = (
        bool(selected)
        and not draft.get("scope_blocked")
        and not any(isinstance(f, dict) and f.get("blocking") for f in draft.get("findings") or ())
        and (draft.get("validation") or {}).get("passed", True)
    )
    if can_generate:
        return generate_design(prepared, source_digest, draft["digest"], selected)
    return build_empty(prepared, source_digest, draft["digest"])
