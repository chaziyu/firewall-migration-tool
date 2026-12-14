"""Transport-independent migration artifact verification and approval checks."""

from __future__ import annotations

from typing import Any

from fwmigrate.application.errors import ValidationError
from fwmigrate.web_support.artifact_signing import verify_artifact, verify_envelope


class MigrationApprovalService:
    """Verifies workspace envelopes, migration artifacts, and source-digest bindings."""

    def verify_workspace_envelope(self, value: Any) -> dict[str, Any]:
        return verify_envelope(value)

    def verify_rendered_artifact(self, artifact: Any, *, expected_source_digest: str | None = None) -> tuple[Any, dict[str, Any]]:
        rendered = verify_artifact(artifact)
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
