"""Shared source-only draft, selection, and signed artifact helpers for Cisco ASA pairs.

This module owns only deterministic draft identity, selection validation, dependency
closure checks, and HMAC-signed artifact verification shared by
`cisco_asa_to_fortigate` and `cisco_asa_to_palo_alto`. Typed options, planners,
validators, and CLI renderers stay inside each pair package.
"""

from __future__ import annotations

from dataclasses import replace
from enum import Enum
import hashlib
import hmac
import json
import math
from pathlib import Path
import secrets
import time
from typing import Any, Callable
import uuid

VALID_PLANNING_SCOPES = frozenset({"full", "addresses", "services", "objects"})
_READY_DISPOSITIONS = frozenset({"CREATE", "CONFIGURE"})
ARTIFACT_TTL = 1200

# Process-local signing key scoped strictly to ASA offline artifacts.
_ARTIFACT_KEY = secrets.token_bytes(32)


def _json_default(value: Any) -> Any:
    if isinstance(value, Enum):
        return value.value
    if hasattr(value, "to_dict"):
        return value.to_dict()
    if isinstance(value, (set, frozenset)):
        return sorted(str(item) for item in value)
    if isinstance(value, tuple):
        return list(value)
    return str(value)


def canonical_digest(value: Any) -> str:
    """Return deterministic SHA-256 hex digest over canonical JSON serialization."""
    encoded = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        default=_json_default,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def validate_planning_scope(planning_scope: str) -> str:
    if not isinstance(planning_scope, str) or planning_scope not in VALID_PLANNING_SCOPES:
        allowed = ", ".join(sorted(VALID_PLANNING_SCOPES))
        raise ValueError(f"Unsupported planning_scope '{planning_scope}'; expected one of: {allowed}")
    return planning_scope


def command_text(artifact: dict[str, Any]) -> str:
    commands = artifact["commands"]
    return "\n".join(commands) + ("\n" if commands else "")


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
    body = {k: v for k, v in draft.items() if k != "digest"}
    if (
        draft.get("envelope_type") != pair["pair_id"] + "_draft_v2"
        or any(draft.get(k) != v for k, v in pair.items())
        or draft.get("source_digest") != source_digest
        or draft.get("digest") != canonical_digest(body)
        or draft_digest != draft.get("digest")
    ):
        raise ValueError("Source or draft changed; prepare the current design again")

    if draft.get("scope_blocked") and not (allow_empty and selected_groups == []):
        raise ValueError("Blocking source scope issues must be resolved before generation")

    if any(isinstance(f, dict) and f.get("blocking") for f in draft.get("findings") or ()) and not (
        allow_empty and selected_groups == []
    ):
        raise ValueError("Blocking source findings must be resolved before generation")

    validation = draft.get("validation") or {}
    if not validation.get("passed", True) and not (allow_empty and selected_groups == []):
        raise ValueError("Blocking validation errors must be resolved before generation")

    rows_list = draft.get("configuration") or []
    rows = {row["key"]: row for row in rows_list}
    if len(rows) != len(rows_list):
        raise ValueError("Duplicate configuration item identity in draft")

    if not isinstance(selected_groups, list):
        raise ValueError("selected_groups must be a list of configuration item keys")
    if not selected_groups and not allow_empty:
        raise ValueError("Select at least one ready configuration item")
    if any(not isinstance(key, str) for key in selected_groups):
        raise ValueError("selected_groups entries must be strings")
    if len(set(selected_groups)) != len(selected_groups):
        raise ValueError("selected_groups must contain unique keys")

    selected = set(selected_groups)
    for key in selected:
        if key not in rows:
            raise ValueError(f"Unknown configuration item '{key}'")
        row = rows[key]
        if row["render_disposition"] not in _READY_DISPOSITIONS or row["blockers"]:
            raise ValueError(f"Configuration item '{key}' is blocked and cannot be generated")
        if key in row.get("dependencies", ()):
            raise ValueError(f"Configuration item '{key}' has a self-dependency")
        missing_deps = [dep for dep in row.get("dependencies", ()) if dep not in selected]
        if missing_deps:
            raise ValueError(
                f"Configuration item '{key}' requires missing selected dependencies: {', '.join(missing_deps)}"
            )
        missing_sem_deps = [
            dep for dep in row.get("semantic_dependencies", ())
            if dep in rows and rows[dep]["render_disposition"] in _READY_DISPOSITIONS and dep not in selected
        ]
        if missing_sem_deps:
            raise ValueError(
                f"Configuration item '{key}' requires missing semantic dependencies: {', '.join(missing_sem_deps)}"
            )
    return selected


def project_selected_plan(plan: Any, selected: set[str]) -> Any:
    """Project selected items while preserving original IDs, order, blockers, and metadata."""
    projected = tuple(item for item in plan.items if item.item_id in selected)
    return replace(plan, items=projected)


def _sign(artifact: dict[str, Any]) -> str:
    return hmac.new(_ARTIFACT_KEY, canonical_digest(artifact).encode("ascii"), hashlib.sha256).hexdigest()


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
    text = "\n".join(cmd_list) + ("\n" if cmd_list else "")
    cmd_sha = hashlib.sha256(text.encode("utf-8")).hexdigest()
    final_report = {
        **pair,
        **report,
        "source_digest": source_digest,
        "draft_digest": draft_digest,
        "planning_scope": planning_scope,
        "selected_groups": list(selected_groups),
        "command_count": len(cmd_list),
        "command_sha256": cmd_sha,
        "plan_status": "PARTIAL" if is_partial else ("READY" if cmd_list else "EMPTY"),
        "workflow_mode": "OFFLINE_EXPORT",
        "destination_verified": False,
        "deployment_available": False,
        "verification": "Offline export. Destination collisions, hardware compatibility and licensing remain unverified.",
    }
    artifact: dict[str, Any] = {
        "envelope_type": pair["pair_id"] + "_artifact_v2",
        **pair,
        "artifact_id": uuid.uuid4().hex,
        "source_digest": source_digest,
        "draft_digest": draft_digest,
        "planning_scope": planning_scope,
        "selected_groups": list(selected_groups),
        "commands": cmd_list,
        "command_count": len(cmd_list),
        "command_sha256": cmd_sha,
        "deployment_available": False,
        "destination_verified": False,
        "is_partial": bool(is_partial),
        "expires_at": time.time() + ARTIFACT_TTL,
        "report": final_report,
    }
    artifact["signature"] = _sign(artifact)
    return verify_artifact(artifact, pair=pair)


def verify_artifact(artifact: Any, *, pair: dict[str, str]) -> dict[str, Any]:
    if (
        not isinstance(artifact, dict)
        or artifact.get("envelope_type") != pair["pair_id"] + "_artifact_v2"
        or any(artifact.get(k) != v for k, v in pair.items())
    ):
        raise ValueError("A Cisco ASA offline artifact for this pair is required")

    signature = artifact.get("signature")
    body = {k: v for k, v in artifact.items() if k != "signature"}
    if not isinstance(signature, str) or not hmac.compare_digest(signature, _sign(body)):
        raise ValueError("Artifact signature is invalid")

    expiry = artifact.get("expires_at")
    commands = artifact.get("commands")
    report = artifact.get("report")
    if (
        type(expiry) not in {int, float}
        or not math.isfinite(expiry)
        or time.time() >= expiry
        or not isinstance(commands, list)
        or any(not isinstance(line, str) for line in commands)
        or not isinstance(report, dict)
        or artifact.get("deployment_available") is not False
        or not artifact.get("source_digest")
        or report.get("source_digest") != artifact["source_digest"]
        or report.get("draft_digest") != artifact.get("draft_digest")
        or any(report.get(k) != v for k, v in pair.items())
    ):
        raise ValueError("Artifact source or expiry is invalid")

    actual_sha = hashlib.sha256(command_text(artifact).encode("utf-8")).hexdigest()
    if (
        artifact.get("command_count") != len(commands)
        or artifact.get("command_sha256") != actual_sha
        or report.get("command_sha256") != actual_sha
    ):
        raise ValueError("Artifact command digest is invalid")
    return artifact


def write_artifact_files(
    artifact: dict[str, Any],
    output: str | Path,
    *,
    pair: dict[str, str],
    filename: str,
) -> Path:
    verify_artifact(artifact, pair=pair)
    folder = Path(output)
    folder.mkdir(parents=True, exist_ok=True)
    stem, dot, ext = filename.partition(".")
    out_name = f"{stem}_partial{dot}{ext}" if artifact.get("is_partial") else filename
    (folder / out_name).write_bytes(command_text(artifact).encode("utf-8"))
    (folder / "migration_report.json").write_text(
        json.dumps(artifact["report"], ensure_ascii=False, sort_keys=True, indent=2) + "\n",
        encoding="utf-8",
    )
    return folder / out_name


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
