"""Application services for the FortiGate to PAN-OS workflow."""

from .artifact_eligibility import (
    ArtifactEligibilityError,
    DESIGN_APPROVAL_TTL_SECONDS,
    approval_is_current,
    validate_artifact_approval,
    validate_approved_plan,
)
from .decision_documents import (
    build_decision_document,
    load_decision_document,
    options_mapping,
)
from .review import (
    decision_evidence,
    evidence_summary,
)
from .. import (
    PANDecisionMode,
    PANDecisionReviewState,
    PANMigrationDecision,
    PANMigrationDecisionSet,
    PANMigrationOptions,
    build_decision_set,
    make_decision_key,
)
from ..design.deterministic import approve_draft, build_deterministic_draft, draft_context
from ..pipeline import run_migration_pipeline
from ..plan_dependencies import build_plan_dependency_index, item_key
from ..recommendations.support_guidance import build_support_guidance
from ..target.evidence import (
    reconcile_target_evidence,
    target_evidence_changed,
    target_evidence_identity,
)
from ..target.object_reuse import classify_target_object_reuse
from ..target.plan_validation import assess_target_plan, validate_target_plan
from ..target.suggestions import target_device_metadata, target_devices
from ..validation import validate_plan
from ..target.suggestions import suggest_from_target
from ..target.suggestions import discover_target_candidates
from ..target.validation import validate_against_target
from ..requirements import build_mapping_requirements

__all__ = [
    "ArtifactEligibilityError", "DESIGN_APPROVAL_TTL_SECONDS", "approval_is_current",
    "validate_artifact_approval", "validate_approved_plan",
    "build_decision_document",
    "load_decision_document",
    "options_mapping",
    "evidence_summary",
    "decision_evidence",
    "PANDecisionMode", "PANDecisionReviewState",
    "PANMigrationDecision", "PANMigrationDecisionSet", "PANMigrationOptions",
    "build_decision_set", "make_decision_key",
    "build_plan_dependency_index",
    "item_key", "build_support_guidance", "reconcile_target_evidence",
    "target_evidence_changed", "target_evidence_identity",
    "classify_target_object_reuse", "assess_target_plan",
    "validate_target_plan", "target_device_metadata", "target_devices", "validate_plan",
    "discover_target_candidates", "suggest_from_target", "validate_against_target",
    "build_mapping_requirements",
    "run_migration_pipeline", "build_deterministic_draft", "approve_draft",
    "draft_context",
]
