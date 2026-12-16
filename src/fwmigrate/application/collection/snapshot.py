"""Transport-independent collection snapshot import service."""

from __future__ import annotations

from dataclasses import asdict
from typing import Any

from fwmigrate.application.dependencies import ApplicationDependencies
from fwmigrate.application.errors import SourceLimitError
from fwmigrate.application.source.intake import SourceIntakeService, compute_source_digest
from fwmigrate.collection.snapshot import MAX_BYTES, make_snapshot, parse_snapshot
from fwmigrate.source_reporting.web_report import normalize_web_report


class SnapshotImportService:
    """Validates, caches, and builds previews for uploaded collection snapshots."""

    def __init__(self, deps: ApplicationDependencies) -> None:
        self.deps = deps
        self._intake = SourceIntakeService(deps)

    def import_snapshot(
        self,
        raw_bytes: bytes,
        *,
        session_id: str | None = None,
    ) -> dict[str, Any]:
        if len(raw_bytes) > MAX_BYTES:
            raise SourceLimitError("Snapshot exceeds the size limit")
        source = parse_snapshot(raw_bytes)
        digest = compute_source_digest(source.source_text, source.vendor_id, collection_snapshot=True)
        reporter = self.deps.source_reporters.get(source.vendor_id)
        snapshot = make_snapshot(source)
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
        return {
            "success": True,
            "vendor_id": source.vendor_id,
            "snapshot": snapshot,
            "source_digest": digest,
            "collection": {
                "status": source.status.value,
                "parts": [asdict(part) for part in source.parts],
                "warnings": source.warnings,
            },
            "preview": preview,
        }
