"""FastAPI router for Domain 1: capabilities, vendors, and public reference CVEs."""

from __future__ import annotations

from fastapi import APIRouter, Request

from fwmigrate.collection.snapshot import MAX_BYTES
from fwmigrate.web_asgi import dependencies_from
from fwmigrate.web_support.request_controls import is_live_access_allowed, is_offline_backup_allowed

router = APIRouter()


def _peer_context(request: Request) -> tuple[str | None, str]:
    remote_addr = request.client.host if request.client else None
    host_header = request.headers.get("host") or request.url.netloc
    return remote_addr, f"{request.url.scheme}://{host_header}/"


@router.get("/api/capabilities")
async def capabilities(request: Request):
    from fwmigrate.collection.source_limits import FMC_ARCHIVE_BYTES, checkpoint_intake_bytes
    from fwmigrate.native_runtime import native_status

    config = request.app.state.config
    remote_addr, host_url = _peer_context(request)
    offline_allowed = is_offline_backup_allowed(config, remote_addr=remote_addr, host_url=host_url)
    return {
        "live_device_access": is_live_access_allowed(config, remote_addr=remote_addr, host_url=host_url),
        "acceleration_target": config["NATIVE_TARGET"],
        "storage_mode": config["STORAGE_MODE"],
        "acceleration": native_status(),
        "fmc_backup_enabled": offline_allowed,
        "checkpoint_backup_enabled": offline_allowed,
        "checkpoint_backup_max_bytes": checkpoint_intake_bytes(config["MAX_SOURCE_BYTES"]),
        "fmc_backup_max_bytes": FMC_ARCHIVE_BYTES,
        "tsf_enabled": True,
        "tsf_export_formats": list(config["TSF_EXPORT_FORMATS"]),
        "tsf_extract_max_bytes": int(config["TSF_MAX_EXTRACT_BYTES"]),
        "tsf_file_max_bytes": int(config["TSF_MAX_SINGLE_FILE_BYTES"]),
        "tsf_max_zip_mb": int(config["TSF_MAX_ZIP_MB"]),
        "max_upload_mb": int(config["MAX_UPLOAD_MB"]),
    }


@router.get("/api/vendors")
async def list_vendors(request: Request):
    config = request.app.state.config
    remote_addr, host_url = _peer_context(request)
    live_allowed = is_live_access_allowed(config, remote_addr=remote_addr, host_url=host_url)
    deps = dependencies_from(request)
    collectors = {c.vendor_id: c for c in deps.source_collectors.list()} if deps.source_collectors is not None else {}
    sources = [
        {
            "vendor_id": reporter.vendor_id,
            "display_name": getattr(reporter, "display_name", reporter.vendor_id),
            "file_extensions": list(reporter.supported_extensions),
            "max_source_bytes": int(config.get("MAX_SOURCE_BYTES", MAX_BYTES)),
            "max_snapshot_bytes": MAX_BYTES,
            "web_report": True,
            "live_collection": live_allowed and reporter.vendor_id in collectors,
            "collection": (
                {"method": collectors[reporter.vendor_id].method, "connection_fields": collectors[reporter.vendor_id].fields}
                if reporter.vendor_id in collectors
                else None
            ),
        }
        for reporter in deps.source_reporters.list()
    ]
    return {"success": True, "sources": sources}


@router.get("/api/reference/cves")
async def reference_cves(request: Request, refresh: str = ""):
    from fwmigrate.infrastructure.cache.cve_cache import get_cve_reference_dataset

    force_refresh = refresh.strip().lower() in {"1", "true", "yes"}
    fetcher = request.app.state.config.get("CVE_REFERENCE_FETCHER")
    return get_cve_reference_dataset(force_refresh=force_refresh, fetcher=fetcher)
