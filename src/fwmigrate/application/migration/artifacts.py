"""Transport-independent migration artifact bundle, command preview, and download generation."""

from __future__ import annotations

from functools import lru_cache
import io
import zipfile
from typing import Any, BinaryIO, Callable, Mapping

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
        output: BinaryIO | None = None,
    ) -> ArtifactResult:
        buf = output if output is not None else io.BytesIO()
        try:
            with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for arcname, content in files.items():
                    data = content.encode("utf-8") if isinstance(content, str) else content
                    zf.writestr(arcname, data)
            if output is None:
                payload = buf.getvalue()
            else:
                buf.seek(0)
                payload = buf
        except BaseException:
            if output is not None:
                output.close()
            raise
        finally:
            if output is None:
                buf.close()
        return ArtifactResult(filename=bundle_filename, mimetype="application/zip", content=payload)

    def build_source_inventory_bytes(
        self,
        vendor: str,
        analysis: Any,
        *,
        source_name: str | None = None,
        output: BinaryIO | None = None,
    ) -> bytes | BinaryIO:
        buf = output if output is not None else io.BytesIO()
        try:
            self.write_source_inventory(vendor, analysis, buf, source_name=source_name)
            if output is None:
                return buf.getvalue()
            buf.seek(0)
            return buf
        except BaseException:
            if output is not None:
                output.close()
            raise
        finally:
            if output is None:
                buf.close()

    def write_source_inventory(
        self,
        vendor: str,
        analysis: Any,
        output: BinaryIO,
        *,
        source_name: str | None = None,
    ) -> None:
        """Write a vendor workbook to a caller-owned binary stream."""
        kwargs = {"source_name": source_name} if source_name is not None else {}
        self.deps.source_reporters.get(vendor).export_excel(analysis, output, **kwargs)

    def verify_approved_fortigate_to_palo_alto_artifact(
        self,
        payload: dict[str, Any],
        *,
        envelope_verifier: Callable[[Any], dict[str, Any]] = verify_envelope,
    ) -> Any:
        artifact = payload.get("artifact")
        rendered = verify_artifact_payload(
            artifact,
            pair={
                "pair_id": "fortigate_to_palo_alto",
                "source_vendor": "fortigate",
                "target_vendor": "palo_alto",
                "target_version": "11.1",
            },
        )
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
        output: BinaryIO | None = None,
    ) -> ArtifactResult:
        rendered = self.verify_approved_fortigate_to_palo_alto_artifact(
            payload,
            envelope_verifier=envelope_verifier,
        )
        entry = entry_loader(payload)
        require_complete_collection(entry)
        if entry.source_digest != rendered.report["source"]["digest"]:
            raise ValueError("Bundle source does not match the signed artifact")
        commands = "\n".join(rendered.commands)
        if output is not None:
            try:
                with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                    archive.writestr("palo_alto_config.set", commands.encode("utf-8"))
                    with archive.open("source_inventory.xlsx", "w") as workbook:
                        self.write_source_inventory(
                            "fortigate",
                            entry.analysis,
                            workbook,
                            source_name=entry.source_name,
                        )
                output.seek(0)
            except BaseException:
                output.close()
                raise
            return ArtifactResult(
                filename="migration_fortigate_to_palo_alto.zip",
                mimetype="application/zip",
                content=output,
            )

        workbook = self.build_source_inventory_bytes("fortigate", entry.analysis, source_name=entry.source_name)
        return self.build_zip_bundle(
            files={
                "palo_alto_config.set": commands,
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
