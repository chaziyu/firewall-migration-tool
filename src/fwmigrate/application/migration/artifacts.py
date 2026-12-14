"""Transport-independent migration artifact bundle, command preview, and download generation."""

from __future__ import annotations

from functools import lru_cache
import io
import zipfile
from typing import Any, Callable, Mapping

from fwmigrate.application.contracts import AnalysisResult, ArtifactResult
from fwmigrate.application.dependencies import ApplicationDependencies
from fwmigrate.application.errors import ConflictError
from fwmigrate.application.migration.artifact_integrity import (
    verify_artifact_payload,
    verify_envelope,
)
from fwmigrate.application.migration.design import require_complete_collection


@lru_cache(maxsize=1)
def _fg_pa_app() -> Any:
    import fwmigrate.conversion.fortigate_to_palo_alto.application as mod

    return mod


class MigrationArtifactsService:
    """Packages migration artifacts, command previews, and source Excel inventories."""

    def __init__(self, deps: ApplicationDependencies) -> None:
        self.deps = deps

    def build_zip_bundle(
        self,
        *,
        files: Mapping[str, bytes | str],
        bundle_filename: str = "migration_bundle.zip",
    ) -> ArtifactResult:
        buf = io.BytesIO()
        try:
            with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for arcname, content in files.items():
                    data = content.encode("utf-8") if isinstance(content, str) else content
                    zf.writestr(arcname, data)
            payload = buf.getvalue()
        finally:
            buf.close()
        return ArtifactResult(filename=bundle_filename, mimetype="application/zip", content=payload)

    def build_source_inventory_bytes(
        self,
        vendor: str,
        analysis: Any,
        *,
        source_name: str | None = None,
    ) -> bytes:
        buf = io.BytesIO()
        try:
            kwargs = {"source_name": source_name} if source_name is not None else {}
            self.deps.source_reporters.get(vendor).export_excel(analysis, buf, **kwargs)
            return buf.getvalue()
        finally:
            buf.close()

    def verify_approved_fortigate_to_palo_alto_artifact(
        self,
        payload: dict[str, Any],
        *,
        envelope_verifier: Callable[[Any], dict[str, Any]] = verify_envelope,
    ) -> Any:
        artifact = payload.get("artifact")
        rendered = verify_artifact_payload(artifact)
        document = artifact.get("decision_document")
        if not isinstance(document, dict):
            raise ValueError("A migration artifact is required")
        approval = envelope_verifier(document.get("design_approval"))
        _fg_pa_app().validate_artifact_approval(rendered, document, approval)
        if not rendered.commands and rendered.report.get("plan_status") != "READY_NO_CHANGES":
            raise ConflictError(
                "No PAN-OS commands are currently renderable. Complete the required target mappings first."
            )
        return rendered

    def build_fortigate_to_palo_alto_bundle(
        self,
        payload: dict[str, Any],
        entry_loader: Callable[[dict[str, Any]], AnalysisResult],
        *,
        envelope_verifier: Callable[[Any], dict[str, Any]] = verify_envelope,
    ) -> ArtifactResult:
        rendered = self.verify_approved_fortigate_to_palo_alto_artifact(
            payload,
            envelope_verifier=envelope_verifier,
        )
        entry = entry_loader(payload)
        require_complete_collection(entry)
        if entry.source_digest != rendered.report["source"]["digest"]:
            raise ValueError("Bundle source does not match the signed artifact")
        workbook = self.build_source_inventory_bytes(
            "fortigate",
            entry.analysis,
            source_name=entry.source_name,
        )
        return self.build_zip_bundle(
            files={
                "palo_alto_config.set": "\n".join(rendered.commands),
                "source_inventory.xlsx": workbook,
            },
            bundle_filename="migration_fortigate_to_palo_alto.zip",
        )

    def build_command_preview(
        self,
        payload: dict[str, Any],
        *,
        envelope_verifier: Callable[[Any], dict[str, Any]] = verify_envelope,
    ) -> dict[str, Any]:
        rendered = self.verify_approved_fortigate_to_palo_alto_artifact(
            payload,
            envelope_verifier=envelope_verifier,
        )
        decision_document = payload["artifact"]["decision_document"]
        decisions = decision_document["decisions"]
        return {
            "success": True,
            "commands": list(rendered.commands),
            "command_text": "\n".join(rendered.commands),
            "command_count": len(rendered.commands),
            "command_sha256": rendered.report["command_sha256"],
            "no_changes_required": not rendered.commands,
            "review_summary": {
                "pending": sum(
                    item["review_state"] == "PENDING" and item["mode"] not in {"AUTO", "UNSUPPORTED"}
                    for item in decisions
                ),
                "manual": rendered.report["counts"].get("MANUAL_REVIEW", 0),
                "unsupported": rendered.report["counts"].get("UNSUPPORTED", 0),
            },
        }

    def build_command_download(
        self,
        payload: dict[str, Any],
        *,
        envelope_verifier: Callable[[Any], dict[str, Any]] = verify_envelope,
    ) -> ArtifactResult:
        rendered = self.verify_approved_fortigate_to_palo_alto_artifact(
            payload,
            envelope_verifier=envelope_verifier,
        )
        return ArtifactResult(
            filename="palo_alto_config.set",
            mimetype="text/plain",
            content="\n".join(rendered.commands).encode("utf-8"),
        )
