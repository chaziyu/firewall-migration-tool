"""Native FULL_EXPORT job lifecycle and archive download for Cisco FDM."""

from contextlib import contextmanager
import hashlib
import re
import secrets
import threading
import time
import uuid

from ...contracts import CollectionError
from .transport import request_fdm

_EXPORT_LOCK = threading.Lock()
_ACTIVE_EXPORTS: set[str] = set()

_SUCCESS_STATES = {"SUCCESS", "COMPLETED"}
_FAILURE_STATES = {"FAILED", "ERROR", "CANCELLED", "ABORTED"}
_IN_PROGRESS_STATES = {"IN_PROGRESS", "QUEUED", "PENDING", "RUNNING", "SCHEDULED"}


@contextmanager
def device_export_guard(host, port):
    """Prevent overlapping FDM exports initiated by this tool for the same appliance."""
    key = f"{host}:{port}"
    with _EXPORT_LOCK:
        if key in _ACTIVE_EXPORTS:
            raise CollectionError("An FDM configuration export is already in progress for this device.")
        _ACTIVE_EXPORTS.add(key)
    try:
        yield
    finally:
        with _EXPORT_LOCK:
            _ACTIVE_EXPORTS.discard(key)


def _is_safe_id(value):
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.-]+", value.strip()) is not None


def start_full_export(session, base, api_version, *, deployed_objects_only=True, request_fn=request_fdm):
    """Initiate a native FULL_EXPORT job on Cisco FDM with temporary encryption."""
    disk_file_name = f"fwmigrate-{uuid.uuid4().hex}.zip"
    encryption_key = secrets.token_urlsafe(24)
    payload = {
        "type": "scheduleconfigexport",
        "configExportType": "FULL_EXPORT",
        "deployedObjectsOnly": bool(deployed_objects_only),
        "diskFileName": disk_file_name,
        "encryptionKey": encryption_key,
        "doNotEncrypt": False,
    }
    response = request_fn(
        session, base, "POST", f"{base}/api/fdm/{api_version}/action/configexport", json_body=payload
    )
    data = response.json()
    if not isinstance(data, dict):
        raise CollectionError("FDM configexport returned a malformed response.")
    schedule_uuid = data.get("scheduleUuid") or data.get("uuid") or data.get("id")
    if not isinstance(schedule_uuid, str) or not schedule_uuid.strip():
        raise CollectionError("FDM configexport did not return a scheduleUuid for job correlation.")
    return {
        "schedule_uuid": schedule_uuid.strip(),
        "disk_file_name": disk_file_name,
        "encryption_key": encryption_key,
    }


def _match_export_job(jobs, schedule_uuid, disk_file_name):
    for job in jobs:
        if not isinstance(job, dict):
            continue
        if job.get("scheduleUuid") == schedule_uuid:
            return job
        if not job.get("scheduleUuid") and job.get("diskFileName") == disk_file_name:
            return job
    return None


def poll_export_job(
    session,
    base,
    api_version,
    schedule_uuid,
    disk_file_name,
    *,
    timeout_seconds=600,
    poll_interval=2.0,
    request_fn=request_fdm,
    sleep_fn=time.sleep,
    monotonic_fn=time.monotonic,
):
    """Poll FDM configexportstatus until the correlated export job completes or fails."""
    deadline = monotonic_fn() + float(timeout_seconds)
    interval = float(poll_interval)
    list_url = f"{base}/api/fdm/{api_version}/jobs/configexportstatus"
    matched_job_id = None

    while True:
        target_url = (
            f"{base}/api/fdm/{api_version}/jobs/configexportstatus/{matched_job_id}"
            if matched_job_id
            else list_url
        )
        response = request_fn(session, base, "GET", target_url)
        data = response.json()
        if isinstance(data, dict) and isinstance(data.get("items"), list):
            job = _match_export_job(data["items"], schedule_uuid, disk_file_name)
        elif isinstance(data, dict) and matched_job_id:
            job = data if (data.get("scheduleUuid") == schedule_uuid or data.get("id") == matched_job_id) else None
        else:
            job = None

        if isinstance(job, dict):
            job_id = job.get("id") or job.get("objId")
            if _is_safe_id(job_id):
                matched_job_id = job_id.strip()
            raw_state = str(job.get("status") or job.get("jobStatus") or job.get("state") or "").strip().upper()
            raw_msg = str(job.get("statusMessage") or job.get("message") or "").strip()
            safe_msg = raw_msg[:200] if raw_msg else ""

            if raw_state in _SUCCESS_STATES:
                return {
                    "job_id": matched_job_id,
                    "schedule_uuid": schedule_uuid,
                    "disk_file_name": job.get("diskFileName") or disk_file_name,
                    "status": raw_state,
                    "status_message": safe_msg,
                }
            if raw_state in _FAILURE_STATES:
                detail = f" ({safe_msg})" if safe_msg else ""
                raise CollectionError(f"FDM configuration export job failed with status {raw_state}{detail}.")
            if raw_state and raw_state not in _IN_PROGRESS_STATES:
                raise CollectionError(f"FDM configuration export returned unexpected job state '{raw_state}'.")

        if monotonic_fn() >= deadline:
            raise CollectionError("FDM configuration export timed out before completion.")
        sleep_fn(interval)
        interval = min(interval * 1.5, 10.0)


def _resolve_config_file_ref(session, base, api_version, job_info, request_fn=request_fdm):
    """Resolve the download object ID or filename strictly from the matched job or configfiles list."""
    if _is_safe_id(job_info.get("job_id")):
        return job_info["job_id"]
    disk_file_name = job_info.get("disk_file_name", "")
    response = request_fn(session, base, "GET", f"{base}/api/fdm/{api_version}/action/configfiles")
    data = response.json()
    items = data.get("items", []) if isinstance(data, dict) else []
    for item in items:
        if isinstance(item, dict) and (item.get("diskFileName") == disk_file_name or item.get("name") == disk_file_name):
            ref = item.get("id") or item.get("name") or item.get("diskFileName")
            if _is_safe_id(ref):
                return ref.strip()
    if _is_safe_id(disk_file_name):
        return disk_file_name
    raise CollectionError("FDM export file could not be resolved for download.")


def download_config_archive(
    session,
    base,
    api_version,
    job_info,
    dest_path,
    *,
    max_bytes=100_000_000,
    request_fn=request_fdm,
):
    """Stream the completed FDM configuration ZIP archive to dest_path and verify integrity."""
    file_ref = _resolve_config_file_ref(session, base, api_version, job_info, request_fn=request_fn)
    url = f"{base}/api/fdm/{api_version}/action/downloadconfigfile/{file_ref}"
    response = request_fn(session, base, "GET", url, stream=True)

    hasher = hashlib.sha256()
    total_bytes = 0
    header = b""

    try:
        with open(dest_path, "wb") as handle:
            if callable(getattr(response, "iter_content", None)):
                chunks = response.iter_content(chunk_size=65536)
            else:
                chunks = (getattr(response, "content", b"") or b"",)
            for chunk in chunks:
                if not chunk:
                    continue
                total_bytes += len(chunk)
                if total_bytes > max_bytes:
                    raise CollectionError("FDM configuration archive exceeds the configured size limit.")
                if len(header) < 4:
                    header += chunk[: 4 - len(header)]
                hasher.update(chunk)
                handle.write(chunk)
    finally:
        close_fn = getattr(response, "close", None)
        if callable(close_fn):
            close_fn()

    if total_bytes < 4 or header[:2] != b"PK":
        raise CollectionError("Downloaded FDM configuration archive is not a valid ZIP file.")
    return {"bytes": total_bytes, "sha256": hasher.hexdigest(), "file_ref": file_ref}
