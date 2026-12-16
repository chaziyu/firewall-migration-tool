"""Cisco FDM live collection orchestration using native FULL_EXPORT."""

import json
import os
import tempfile
from dataclasses import asdict
from datetime import datetime, timezone

from fwmigrate.sanitization.secret_redaction import sanitize_source_attributes

from ...contracts import CollectedSource, CollectionError, CollectionStatus
from .archive import process_export_archive
from .completeness import evaluate_fdm_completeness
from .config_export import device_export_guard, download_config_archive, poll_export_job, start_full_export
from .discovery import discover_fdm
from .transport import FDM_NATIVE_EXPORT_FORMAT, create_session, request_fdm, validate_fdm_options


class CiscoFDMCollector:
    """Read-only Cisco FDM collector using native FULL_EXPORT."""

    vendor_id = "cisco_ftd"
    method = "https"

    def __init__(self, session_factory=None):
        self._session_factory = session_factory

    def validate_options(self, connection):
        return validate_fdm_options(connection)

    def _session(self, options):
        return create_session(options, session_factory=self._session_factory)

    def test_connection(self, options):
        session, base = self._session(options)
        try:
            return discover_fdm(session, base, request_fn=request_fdm)
        finally:
            session.close()

    def discover(self, options):
        session, base = self._session(options)
        try:
            return discover_fdm(session, base, request_fn=request_fdm)
        finally:
            session.close()

    def collect(self, options):
        session = None
        collection_started = datetime.now(timezone.utc).isoformat()
        encryption_key = None
        try:
            session, base = self._session(options)
            system_info = discover_fdm(session, base, request_fn=request_fdm)
            api_version = system_info["api_version"]

            with device_export_guard(options["host"], options["port"]):
                export_job = start_full_export(
                    session,
                    base,
                    api_version,
                    deployed_objects_only=options.get("deployed_objects_only", True),
                    request_fn=request_fdm,
                )
                encryption_key = export_job["encryption_key"]
                job_info = poll_export_job(
                    session,
                    base,
                    api_version,
                    export_job["schedule_uuid"],
                    export_job["disk_file_name"],
                    timeout_seconds=options.get("export_timeout_seconds", 600),
                    poll_interval=options.get("poll_interval_seconds", 2.0),
                    request_fn=request_fdm,
                )

                with tempfile.TemporaryDirectory(prefix="fwmigrate-fdm-") as tmpdir:
                    archive_path = os.path.join(tmpdir, "fdm-export.zip")
                    download_info = download_config_archive(
                        session,
                        base,
                        api_version,
                        job_info,
                        archive_path,
                        max_bytes=options.get("max_archive_bytes", 100_000_000),
                        request_fn=request_fdm,
                    )
                    extracted = process_export_archive(
                        archive_path,
                        encryption_key=encryption_key,
                        max_extracted_bytes=options.get("max_extracted_bytes", 250_000_000),
                    )
                encryption_key = None

            status, parts, warnings = evaluate_fdm_completeness(extracted["records"], stages_ok=True)
            if status == CollectionStatus.FAILED:
                raise CollectionError("FDM native export contained no usable configuration records.")

            collection_finished = datetime.now(timezone.utc).isoformat()
            native_meta = extracted["metadata"]
            software_version = native_meta.get("softwareVersion") or system_info.get("software_version")
            deployed_only = bool(options.get("deployed_objects_only", True))
            bundle = {
                "format": FDM_NATIVE_EXPORT_FORMAT,
                "source": "fdm-native-full-export",
                "metadata": {
                    "management_mode": "fdm",
                    "software_version": software_version,
                    "api_version": native_meta.get("apiVersion") or api_version,
                    "hardware_model": native_meta.get("hardwareModel") or system_info.get("hardware_model"),
                    "hostname": system_info.get("hostname"),
                    "ha_status": system_info.get("ha_status"),
                    "export_type": native_meta.get("exportType") or "FULL_EXPORT",
                    "deployed_objects_only": deployed_only,
                    "configuration_state": "deployed_objects_only" if deployed_only else "includes_pending_changes",
                    "archive_sha256": download_info["sha256"],
                    "archive_bytes": download_info["bytes"],
                },
                "collection": {
                    "management_mode": "fdm",
                    "status": status.value,
                    "window_start": collection_started,
                    "window_end": collection_finished,
                    "job_id": job_info.get("job_id"),
                    "schedule_uuid": job_info.get("schedule_uuid"),
                    "parts": [asdict(part) for part in parts],
                },
                "records": extracted["records"],
            }
            safe = sanitize_source_attributes(bundle)
            source_metadata = {
                "management_mode": "fdm",
                "fmc_version": str(software_version) if software_version else None,
                "configuration_state": "deployed_objects_only" if deployed_only else "includes_pending_changes",
                "collection_status": status.value,
            }
            return CollectedSource(
                self.vendor_id,
                json.dumps(safe),
                "live-cisco-fdm.json",
                self.method,
                status,
                source_metadata,
                tuple(parts),
                warnings,
            )
        except CollectionError:
            raise
        except Exception as exc:
            raise CollectionError("FDM connection or collection failed.") from exc
        finally:
            encryption_key = None
            if session is not None:
                session.close()
