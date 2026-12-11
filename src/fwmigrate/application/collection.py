"""Application operations for vendor-native live collection and snapshots."""

from __future__ import annotations

from fwmigrate.application.source import SourceApplicationService, compute_source_digest
from fwmigrate.collection import CollectionError, CollectionStatus
from fwmigrate.collection.registry import source_collectors
from fwmigrate.collection.snapshot import MAX_BYTES, make_snapshot, parse_snapshot
from fwmigrate.source_reporting import source_reporters
from fwmigrate.source_reporting.web_report import normalize_web_report


class CollectionApplicationError(ValueError):
    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.status = status


class CollectionApplicationService:
    """Run injected collectors and produce sanitized, report-ready evidence."""

    def __init__(self, sources: SourceApplicationService, *, collector_registry=source_collectors,
                 reporter_registry=source_reporters) -> None:
        self._sources = sources
        self._collectors = collector_registry
        self._reporters = reporter_registry

    def _collector(self, vendor, connection):
        try:
            collector = self._collectors.get(vendor)
            options = collector.validate_options(connection)
        except (AttributeError, ValueError, TypeError):
            raise CollectionApplicationError("Invalid collection request.") from None
        return collector, options

    @staticmethod
    def _safe_failure(vendor: str, *, testing: bool) -> str:
        if vendor == "cisco_asa":
            return "ASA connection or configuration-read authorization failed." if testing else "ASA rejected or could not verify a configuration read."
        return "Connection failed. Check the device and credentials." if testing else "Collection or extraction failed. Check the device configuration and connection."

    def test_connection(self, vendor, connection) -> dict:
        collector, options = self._collector(vendor, connection)
        try:
            collector.test_connection(options)
        except CollectionError:
            raise CollectionApplicationError(self._safe_failure(collector.vendor_id, testing=True), 502) from None
        except Exception:
            raise CollectionApplicationError(self._safe_failure(collector.vendor_id, testing=True), 502) from None
        return {"success": True, "status": "CONNECTED"}

    def collect(self, vendor, connection) -> dict:
        collector, options = self._collector(vendor, connection)
        try:
            source = collector.collect(options)
            if source.vendor_id != collector.vendor_id:
                raise CollectionApplicationError("Collector returned a mismatched source vendor.", 502)
            if source.status == CollectionStatus.FAILED or not source.source_text.strip():
                raise CollectionApplicationError("Collection returned no usable source.", 502)
            snapshot = make_snapshot(source)
            digest = compute_source_digest(
                snapshot["source_text"], source.vendor_id, collection_snapshot=source.vendor_id == "cisco_asa"
            )
            reporter = self._reporters.get(source.vendor_id)
            analysis = reporter.analyze_source(snapshot["source_text"])
            self._sources.cache(
                source.vendor_id, digest, analysis, snapshot["source_text"],
                collection_status=source.status, evidence=snapshot,
            )
            preview = normalize_web_report(reporter.build_preview(analysis), source.vendor_id, copy=False)
            preview["source_digest"] = digest
            return {
                "success": True,
                "collection": {
                    "vendor": source.vendor_id, "method": source.method, "status": snapshot["status"],
                    "parts": snapshot["parts"], "warnings": snapshot["warnings"],
                },
                "preview": preview,
                "snapshot": snapshot,
                "source_digest": digest,
            }
        except CollectionApplicationError:
            raise
        except CollectionError:
            raise CollectionApplicationError(self._safe_failure(collector.vendor_id, testing=False), 502) from None
        except Exception:
            raise CollectionApplicationError(self._safe_failure(collector.vendor_id, testing=False), 502) from None

    def import_snapshot(self, raw: bytes, *, max_bytes: int = MAX_BYTES) -> dict:
        if not isinstance(raw, bytes) or len(raw) > max_bytes:
            raise CollectionApplicationError("Snapshot exceeds the size limit.", 413)
        try:
            source = parse_snapshot(raw)
            snapshot = make_snapshot(source)
            digest = compute_source_digest(
                snapshot["source_text"], source.vendor_id, collection_snapshot=source.vendor_id == "cisco_asa"
            )
            reporter = self._reporters.get(source.vendor_id)
            analysis = reporter.analyze_source(snapshot["source_text"])
            self._sources.cache(
                source.vendor_id, digest, analysis, snapshot["source_text"],
                collection_status=source.status, evidence=snapshot,
            )
            preview = normalize_web_report(reporter.build_preview(analysis), source.vendor_id, copy=False)
            preview["source_digest"] = digest
            return {
                "success": True, "vendor_id": source.vendor_id, "snapshot": snapshot,
                "source_digest": digest,
                "collection": {
                    "status": source.status.value,
                    "parts": [{"name": part.name, "status": part.status, "complete": part.complete,
                               "count": part.count, "failure_reason": part.failure_reason} for part in source.parts],
                    "warnings": list(source.warnings),
                },
                "preview": preview,
            }
        except CollectionApplicationError:
            raise
        except (ValueError, KeyError, TypeError):
            raise CollectionApplicationError("Invalid or unsupported collection snapshot.") from None
        except Exception:
            raise CollectionApplicationError("Snapshot import failed.") from None
