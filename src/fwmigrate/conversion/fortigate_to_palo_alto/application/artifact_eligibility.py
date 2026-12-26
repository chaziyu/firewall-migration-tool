"""Approval binding for browser-held FortiGate -> PAN-OS artifacts.

Callers authenticate both envelopes before checking these pair-specific facts.
"""

from dataclasses import asdict
import math
import time

from ..design.draft import design_digest
from ..plan_dependencies import item_key

DESIGN_APPROVAL_TTL_SECONDS = 24 * 60 * 60


class ArtifactEligibilityError(ValueError):
    """Eligibility failure identified by a stable, non-public reason code."""

    def __init__(self, reason_code):
        self.reason_code = reason_code
        super().__init__()


def approval_is_current(approval):
    expires = approval.get("expires_at")
    return (type(expires) in {int, float} and math.isfinite(expires)
            and time.time() < expires)


def validate_artifact_approval(rendered, document, approval):
    report = rendered.report
    if approval.get("envelope_type") != "pan_design_approval":
        raise ArtifactEligibilityError("APPROVAL_REQUIRED")
    if not approval_is_current(approval):
        raise ArtifactEligibilityError("APPROVAL_EXPIRED")
    context = approval["context"]
    if report.get("workflow_mode", "DESTINATION_AWARE") != context.get("workflow_mode", "DESTINATION_AWARE"):
        raise ArtifactEligibilityError("WORKFLOW_MISMATCH")
    if (report.get("approved_design_digest") != approval.get("draft_digest")
            or not approval.get("draft_digest")
            or report.get("source", {}).get("digest") != context.get("source_digest")
            or document.get("source_digest") != context.get("source_digest")):
        raise ArtifactEligibilityError("SOURCE_OR_DESIGN_MISMATCH")
    target = report.get("target_evidence") or {}
    if (target.get("config_digest") != context.get("reference_digest")
            or target.get("device") != context.get("target_device")):
        raise ArtifactEligibilityError("TARGET_EVIDENCE_MISMATCH")
    fields = ('value', 'review_state', 'approved_operation', 'approval_context',
              'evidence_source', 'evidence_type', 'evidence_value', 'target_object',
              'evidence_target_digest', 'evidence_target_device')
    for row in document.get("decisions", ()):
        if row.get("review_state") == "CONFIRMED" or row.get("mode") == "AUTO":
            if {field: row.get(field) for field in fields} != approval.get("decisions", {}).get(row['key']):
                raise ArtifactEligibilityError("DECISIONS_MISMATCH")
    for item in report.get("items", ()):
        if item.get("render_disposition") == "BLOCK":
            continue
        row = approval.get("configuration", {}).get(item["item_key"])
        if (not row or row.get("status") != "READY"
                or row.get("operation") != item.get("render_disposition")
                or row.get("target_name") != item.get("target_name")
                or row.get("target_scope") != (item.get("virtual_router")
                    if item.get("source_object_type") == "static_route" else item.get("target_vsys"))):
            raise ArtifactEligibilityError("CONFIGURATION_UNAPPROVED")


def validate_approved_plan(plan, approval):
    from ..target.plan_validation import _items

    current = {item_key(item): item for item in _items(plan)}
    for key, row in approval["configuration"].items():
        if key not in current or design_digest(row["configuration"]) != design_digest(asdict(current[key])):
            raise ArtifactEligibilityError("CONFIGURATION_CHANGED")
