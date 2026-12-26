"""Deterministic Check Point R81 to FortiOS 7.4.6 review, approval, and artifact export."""

from dataclasses import replace
import hashlib
import math
import time
import uuid

from ..design.deterministic import (
    ARTIFACT_TYPE,
    PAIR,
    approve_draft,
    build_draft,
    validate_approval,
)
from ..design.proposals import propose_target_options
from ..models import CPFGFinding
from ..options import CPFGMigrationOptions
from ..planner import CheckPointToFortiGatePlanner
from ..planning.source_scope import source_scopes as _get_source_scopes
from ..rendering.fortigate import FGCLIRenderer
from ..review.coverage import build_coverage
from ..review.workflow import build_review_report
from ..target.comparison import classify_target_reuse
from ..target.evidence import build_target_evidence


def source_scopes(analysis):
    return _get_source_scopes(analysis.config)


def _options(value):
    if isinstance(value, CPFGMigrationOptions):
        return value
    if not isinstance(value, dict):
        raise ValueError("Check Point to FortiGate options must be an object")
    try:
        return CPFGMigrationOptions(**value)
    except (TypeError, ValueError) as exc:
        raise ValueError("Invalid Check Point to FortiGate options") from exc


def _plan(analysis, options, source_digest, *, target=None, target_source_text=None, target_metadata=None):
    parsed = propose_target_options(analysis.config, _options(options))
    plan = CheckPointToFortiGatePlanner().plan(analysis.config, analysis.derived, parsed)

    if any(
        str(getattr(issue, "severity", "")).casefold() == "error"
        for issue in getattr(getattr(analysis, "validation", None), "issues", ())
    ):
        plan = replace(
            plan,
            items=tuple(replace(row, blockers=tuple(dict.fromkeys((*row.blockers, "SOURCE_VALIDATION_ERRORS")))) for row in plan.items),
            findings=(
                *plan.findings,
                CPFGFinding(
                    code="SOURCE_VALIDATION_ERRORS",
                    severity="error",
                    message="Check Point source validation errors must be resolved before approval.",
                    source_path="validation",
                    blocking=True,
                ),
            ),
        )

    evidence = None
    if target is not None:
        evidence = build_target_evidence(target, target_source_text, target_metadata, parsed)
        plan = classify_target_reuse(plan, evidence, parsed)
    elif target_source_text is not None or target_metadata is not None:
        raise ValueError("FortiGate target source and metadata require parsed evidence")

    draft = build_draft(plan, parsed, source_digest, evidence["digest"] if evidence else None)
    return plan, parsed, draft


def run_migration_pipeline(
    analysis,
    options=None,
    *,
    source_digest="cli-source",
    target=None,
    target_source_text=None,
    target_metadata=None,
):
    plan, parsed, _ = _plan(
        analysis,
        options or {},
        source_digest,
        target=target,
        target_source_text=target_source_text,
        target_metadata=target_metadata,
    )
    rendered = FGCLIRenderer().render(plan)
    return plan, rendered, parsed


def build_review(
    analysis,
    options,
    source_digest,
    *,
    target=None,
    target_source_text=None,
    target_metadata=None,
):
    plan, parsed, draft = _plan(
        analysis,
        options,
        source_digest,
        target=target,
        target_source_text=target_source_text,
        target_metadata=target_metadata,
    )
    rendered = FGCLIRenderer().render(plan)
    inventory = getattr(analysis, "source_objects", ())
    return {
        "draft": draft,
        "plan": plan,
        "options": parsed,
        "requirements": [
            {
                "key": item.key,
                "source_scope": item.source_scope,
                "source_kind": item.source_kind,
                "source_name": item.source_name,
                "target_field": item.target_field,
                "label": item.label,
                "value": item.value,
                "choices": list(item.choices),
            }
            for item in plan.decisions
        ],
        "report": {
            **build_review_report(plan),
            **rendered.report,
            "coverage": build_coverage(plan, inventory),
            "destination_snapshot_compared": target is not None,
            "target_digest": draft.get("target_digest"),
        },
        "rendered": rendered,
    }


def approve_design(review, signed_draft, selected_items):
    if not isinstance(signed_draft, dict) or signed_draft.get("digest") != review["draft"].get("digest"):
        raise ValueError("Check Point to FortiGate draft changed; prepare the current design again")
    return approve_draft(review["plan"], signed_draft, selected_items)


def build_artifact(
    analysis,
    options,
    source_digest,
    approval,
    *,
    target=None,
    target_source_text=None,
    target_metadata=None,
    _prepared_review=None,
):
    review = _prepared_review if _prepared_review is not None else build_review(
        analysis,
        options,
        source_digest,
        target=target,
        target_source_text=target_source_text,
        target_metadata=target_metadata,
    )
    approved = validate_approval(review["plan"], review["draft"], approval)
    rendered = FGCLIRenderer().render(review["plan"], approved_items=approved)
    if rendered.command_sha256 != approval.get("command_sha256"):
        raise ValueError("Approved Check Point to FortiGate command bytes changed")

    inventory = getattr(analysis, "source_objects", ())
    report = {
        **rendered.report,
        "destination_snapshot_compared": target is not None,
        "target_digest": review["draft"].get("target_digest"),
        "coverage": build_coverage(review["plan"], inventory, approved_items=approved),
        "source_digest": source_digest,
        "approved_design_digest": approval["draft_digest"],
        "approved_items": sorted(approved),
        "design_approval": approval,
        "expires_at": approval["expires_at"],
    }
    return {
        "envelope_type": ARTIFACT_TYPE,
        **PAIR,
        "artifact_id": uuid.uuid4().hex,
        "command_text": rendered.command_text,
        "command_count": rendered.command_count,
        "command_sha256": rendered.command_sha256,
        "report": report,
        "design_approval": approval,
        "source_digest": source_digest,
        "target_digest": review["draft"].get("target_digest"),
        "options": review["options"].to_dict(),
        "expires_at": approval["expires_at"],
        "deployment_available": False,
    }


def verify_export_artifact(artifact):
    if (
        not isinstance(artifact, dict)
        or artifact.get("envelope_type") != ARTIFACT_TYPE
        or any(artifact.get(k) != v for k, v in PAIR.items())
        or artifact.get("deployment_available") is not False
    ):
        raise ValueError("A signed Check Point to FortiGate offline artifact is required")
    expires_at = artifact.get("expires_at")
    approval = artifact.get("design_approval")
    if (
        type(expires_at) not in {int, float}
        or not math.isfinite(expires_at)
        or time.time() >= expires_at
        or not isinstance(approval, dict)
        or approval.get("expires_at") != expires_at
        or approval.get("target_digest") != artifact.get("target_digest")
        or approval.get("source_digest") != artifact.get("source_digest")
    ):
        raise ValueError("Check Point to FortiGate export approval is missing or expired")
    text = artifact.get("command_text")
    if not isinstance(text, str):
        raise ValueError("Artifact command_text is invalid")
    actual = hashlib.sha256(text.encode("utf-8")).hexdigest()
    report = artifact.get("report")
    if (
        actual != artifact.get("command_sha256")
        or actual != approval.get("command_sha256")
        or not isinstance(report, dict)
        or report.get("command_sha256") != actual
        or report.get("approved_design_digest") != approval.get("draft_digest")
    ):
        raise ValueError("Check Point to FortiGate artifact integrity check failed")
    return artifact


def export_decisions(source_digest, options):
    parsed = _options(options)
    return {
        "format_version": 1,
        "envelope_type": "checkpoint_to_fortigate_mapping_v1",
        **PAIR,
        "source_digest": source_digest,
        "options": parsed.to_dict(),
    }


def import_decisions(document, source_digest):
    if (
        not isinstance(document, dict)
        or document.get("format_version") != 1
        or document.get("envelope_type") != "checkpoint_to_fortigate_mapping_v1"
        or document.get("source_digest") != source_digest
        or any(document.get(k) != v for k, v in PAIR.items())
    ):
        raise ValueError("Check Point to FortiGate mapping belongs to a different pair or source")
    return _options(document.get("options", {})).to_dict()


def write_files(rendered, output):
    FGCLIRenderer().write_files(rendered, output)
