"""Transport-independent migration artifact verification and approval checks."""

from __future__ import annotations

from dataclasses import replace
from functools import lru_cache
import time
from typing import Any, Callable

from fwmigrate.application.contracts import AnalysisResult
from fwmigrate.application.errors import ValidationError
from fwmigrate.application.migration.artifact_integrity import (
    verify_artifact_payload,
    verify_envelope,
)


@lru_cache(maxsize=1)
def _fg_pa_app() -> Any:
    import fwmigrate.conversion.fortigate_to_palo_alto.application as mod

    return mod


class MigrationApprovalService:
    """Verifies workspace envelopes, migration artifacts, design approvals, and decision approvals."""

    def verify_workspace_envelope(self, value: Any) -> dict[str, Any]:
        return verify_envelope(value)

    def verify_rendered_artifact(
        self,
        artifact: Any,
        *,
        expected_source_digest: str | None = None,
    ) -> tuple[Any, dict[str, Any]]:
        rendered = verify_artifact_payload(artifact)
        document = artifact.get("decision_document")
        if not isinstance(document, dict):
            raise ValidationError("Artifact decision document is required")
        if expected_source_digest is not None and document.get("source_digest") != expected_source_digest:
            raise ValidationError("Migration artifact belongs to a different source configuration")
        return rendered, document

    def verify_pair_export_artifact(
        self,
        app_mod: Any,
        envelope: Any,
        *,
        expected_source_digest: str,
        mismatch_message: str = "Migration artifact belongs to a different source",
    ) -> dict[str, Any]:
        artifact = app_mod.verify_export_artifact(verify_envelope(envelope))
        if artifact.get("source_digest") != expected_source_digest:
            raise ValidationError(mismatch_message)
        return artifact

    @staticmethod
    def decision_approval_snapshot(decisions: Any) -> dict[str, dict[str, Any]]:
        fields = (
            "value",
            "review_state",
            "approved_operation",
            "approval_context",
            "evidence_source",
            "evidence_type",
            "evidence_value",
            "target_object",
            "evidence_target_digest",
            "evidence_target_device",
        )
        result: dict[str, dict[str, Any]] = {}
        for row in decisions.decisions:
            data = row.to_dict()
            result[row.key] = {field: data[field] for field in fields}
        return result

    def validate_reviewed_design_document(
        self,
        payload: dict[str, Any],
        entry: AnalysisResult,
        *,
        target_context_loader: Callable[[dict[str, Any]], Any],
        strict: bool = False,
        envelope_verifier: Callable[[Any], dict[str, Any]] = verify_envelope,
    ) -> tuple[Any, dict[str, Any] | None]:
        app_mod = _fg_pa_app()
        if payload.get("target_intent") is not None:
            raise ValueError("Target intent import is retired; use explicit draft mappings")
        document = payload.get("decision_document")
        if not isinstance(document, dict):
            return document, None
        decisions = app_mod.load_decision_document(document, entry.source_digest)
        approval = document.get("design_approval")
        if approval is None:
            if any(row.approved_operation for row in decisions.decisions):
                raise ValueError("Draft operations require a signed engineer approval")
            return document, None
        envelope_verifier(approval)
        if approval.get("envelope_type") != "pan_design_approval":
            raise ValueError("A signed design approval is required")
        bound = approval["context"]
        target_context = target_context_loader(
            {**payload, "workflow_mode": payload.get("workflow_mode", bound.get("workflow_mode"))}
        )
        context = app_mod.draft_context(
            entry.source_digest,
            target_context.metadata if target_context else None,
            payload.get("reference_role", bound["reference_role"]),
            target_context.selected_device if target_context else None,
            payload.get("workflow_mode", bound.get("workflow_mode")),
            payload.get("conversion_settings", bound.get("conversion_settings")),
        )
        context["overrides"] = payload.get("draft_overrides", bound.get("overrides", {}))
        if "service_names" in bound or "service_name_overrides" in payload:
            context["service_names"] = payload.get("service_name_overrides", bound.get("service_names", {}))
        current = self.decision_approval_snapshot(decisions)
        stale = not app_mod.approval_is_current(approval) or context != bound or current != approval.get("decisions")
        if stale:
            if strict:
                raise ValueError("Approved design is stale or modified; prepare and review it again")
            decisions = app_mod.PANMigrationDecisionSet(
                tuple(
                    replace(
                        row,
                        value=None,
                        review_state=app_mod.PANDecisionReviewState.PENDING,
                        approved_operation=None,
                        approval_context=None,
                        evidence_source=None,
                        evidence_type=None,
                        evidence_value=None,
                        target_object=None,
                    )
                    if row.approved_operation or row.approval_context
                    else row
                    for row in decisions.decisions
                )
            )
            return app_mod.build_decision_document(entry.source_digest, decisions), None
        return document, approval

    def approve_design(
        self,
        payload: dict[str, Any],
        entry: AnalysisResult,
        *,
        deterministic_state_builder: Callable[[dict[str, Any], AnalysisResult], tuple[dict[str, Any], Any, dict[str, Any] | None]],
        envelope_verifier: Callable[[Any], dict[str, Any]] = verify_envelope,
    ) -> dict[str, Any]:
        app_mod = _fg_pa_app()
        signed = envelope_verifier(payload.get("draft"))
        if signed.get("envelope_type") != "pan_migration_draft":
            raise ValueError("A signed deterministic draft is required")
        state, draft, previous_approval = deterministic_state_builder(payload, entry)
        body = state.get('_draft_body')
        if body is None:
            body = draft.to_dict()
        if signed.get("digest") != body["digest"] or payload.get("draft_digest") != body["digest"]:
            raise ValueError("Draft is stale; prepare and review the current configuration")
        selected = payload.get("selected_groups")
        confirmed, approval = self._approve_prepared_design(state, draft, body, selected, previous_approval)
        document = app_mod.build_decision_document(
            entry.source_digest,
            confirmed,
            state["target_context"].metadata
            if state["target_context"] and body["context"]["reference_role"] == "DESTINATION"
            else None,
        )
        document["design_approval"] = approval
        document["draft_required"] = True
        return {
            "success": True,
            "approved_count": len(selected),
            "decision_document": document,
            "decisions": confirmed.to_dict(),
        }

    def _approve_prepared_design(self, state, draft, body, selected, previous_approval=None):
        """Approve the authoritative server-owned draft; callers verify its identity."""
        app_mod = _fg_pa_app()
        confirmed = app_mod.approve_draft(
            state["decisions"],
            draft,
            selected,
            approved_groups=tuple("item:" + key for key in (previous_approval or {}).get("configuration", {})),
            _body=body,
        )
        selected_set = set(selected)
        approved_rows = dict((previous_approval or {}).get("configuration", {}))
        approved_rows.update({row["item_key"]: row for row in body["configuration"] if row["group_key"] in selected_set})
        # Bind the exact approved operations, values, scope, evidence and dependency context.
        approval = {
            "envelope_type": "pan_design_approval",
            "context": body["context"],
            "draft_digest": body["digest"],
            "configuration": approved_rows,
            "expires_at": time.time() + app_mod.DESIGN_APPROVAL_TTL_SECONDS,
            "decisions": self.decision_approval_snapshot(confirmed),
        }
        return confirmed, approval
