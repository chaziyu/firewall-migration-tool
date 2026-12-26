"""Transport-independent migration artifact verification and approval checks."""

from __future__ import annotations

from functools import lru_cache
import time
from typing import Any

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

    def approve_prepared_design(self, state, draft, body, selected):
        """Approve the authoritative server-owned draft; callers verify its identity."""
        app_mod = _fg_pa_app()
        confirmed = app_mod.approve_draft(
            state["decisions"],
            draft,
            selected,
            _body=body,
        )
        selected_set = set(selected)
        approved_rows = {row["item_key"]: row for row in body["configuration"] if row["group_key"] in selected_set}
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
