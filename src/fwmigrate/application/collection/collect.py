"""Transport-independent live configuration collection service."""

from __future__ import annotations

from typing import Any

from fwmigrate.application.contracts import CollectionRequest
from fwmigrate.application.dependencies import ApplicationDependencies
from fwmigrate.application.errors import ExternalServiceError
from fwmigrate.application.source.intake import SourceIntakeService, compute_source_digest
from fwmigrate.collection import CollectionError, CollectionStatus
from fwmigrate.collection.snapshot import make_snapshot
from fwmigrate.source_reporting.web_report import normalize_web_report


class CollectionService:
    """Runs live device collection, snapshot creation, caching, and preview construction."""

    def __init__(self, deps: ApplicationDependencies) -> None:
        self.deps = deps
        self._intake = SourceIntakeService(deps)

    def collect(
        self,
        request: CollectionRequest,
        *,
        session_id: str | None = None,
    ) -> dict[str, Any]:
        collector = self.deps.source_collectors.get(request.vendor)
        options = collector.validate_options(request.params)
        try:
            source = collector.collect(options)
        except CollectionError as exc:
            if collector.vendor_id == "cisco_asa":
                raise ExternalServiceError("ASA rejected or could not verify a configuration read.") from exc
            raise ExternalServiceError(
                "Collection or extraction failed. Check the device configuration and connection."
            ) from exc
        except Exception as exc:
            raise ExternalServiceError(
                "Collection or extraction failed. Check the device configuration and connection."
            ) from exc

        if source.status == CollectionStatus.FAILED or not source.source_text.strip():
            raise ExternalServiceError("Collection returned no usable source.")

        snapshot = make_snapshot(source)
        digest = compute_source_digest(snapshot["source_text"], source.vendor_id, collection_snapshot=True)
        reporter = self.deps.source_reporters.get(source.vendor_id)
        preview = None
        try:
            entry = self._intake.analyze_text(
                source.vendor_id,
                snapshot["source_text"],
                digest=digest,
                session_id=session_id,
                source_name=source.source_name,
                collection_status=source.status,
                evidence=snapshot,
                use_cache=True,
                collection_snapshot=True,
            )
            preview = normalize_web_report(reporter.build_preview(entry.analysis), source.vendor_id, copy=False)
            preview["source_digest"] = digest
        except ValueError:
            if source.vendor_id != "cisco_ftd" or (source.metadata or {}).get("management_mode") != "fdm":
                raise
        return {
            "success": True,
            "collection": {
                "vendor": source.vendor_id,
                "method": source.method,
                "status": snapshot["status"],
                "parts": snapshot["parts"],
                "warnings": snapshot["warnings"],
                "metadata": source.metadata,
            },
            "preview": preview,
            "snapshot": snapshot,
            "source_digest": digest,
        }
