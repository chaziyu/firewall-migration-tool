"""FastAPI router for Domain 6: Check Point and FMC offline backup archives."""

from __future__ import annotations

import atexit
from dataclasses import replace
from typing import Any
from urllib.parse import unquote

from fastapi import APIRouter, Request
from pydantic import BaseModel, ConfigDict

from fwmigrate.collection.contracts import CollectionError
from fwmigrate.infrastructure.artifact_storage import artifact_file_for_app
from fwmigrate.web_asgi import dependencies_from, session_id_from
from fwmigrate.web_support.asgi_transport import (
    acquire_export_permit,
    error_json,
    mounted_file_from,
    stream_artifact_response,
)
from fwmigrate.web_support.request_controls import is_offline_backup_allowed

router = APIRouter()
_CHECKPOINT_BACKUP_SUFFIXES = (".zip", ".tgz", ".tar.gz")


def _backup_basename(value: object) -> str | None:
    if not isinstance(value, str) or not value or len(value) > 255:
        return None
    if any(ord(char) < 32 or ord(char) == 127 for char in value) or "/" in value or "\\" in value or ":" in value:
        return None
    return value if value.lower().endswith(_CHECKPOINT_BACKUP_SUFFIXES) else None


class FmcWorkspaceRequest(BaseModel):
    model_config = ConfigDict(extra="allow")
    backup_id: str


def _ensure_offline(request: Request):
    remote_addr = request.client.host if request.client else None
    host_header = request.headers.get("host") or request.url.netloc
    if not is_offline_backup_allowed(
        request.app.state.config, remote_addr=remote_addr, host_url=f"{request.url.scheme}://{host_header}/",
    ):
        return error_json(403, "Offline backup reading is available only in an offline processing runtime.")
    return None


def _fmc_workspace(request: Request):
    host_app = request.app.state.host_app
    workspace = host_app.extensions.get("fmc_backup_workspace")
    if workspace is not None:
        return workspace
    from fwmigrate.application.source.cisco_ftd.fmc.backup.workspace import BackupWorkspace

    workspace = BackupWorkspace(
        threaded_expiry=(host_app.config["EXECUTION_MODE"] == "threaded"),
        staging_root=host_app.config.get("FMC_STAGING_DIR"),
    )
    host_app.extensions["fmc_backup_workspace"] = workspace
    atexit.register(workspace.clear)
    return workspace


def _fmc_operation(request: Request):
    progress = request.scope.get("fwmigrate.browser_progress")
    if request.app.state.config.get("BROWSER_RUNTIME") and progress is not None:
        from fwmigrate.application.source.cisco_ftd.fmc.backup.operation import BackupOperation

        return BackupOperation(session_id_from(request), progress=progress)
    return None


@router.post("/api/checkpoint-backup/upload")
async def checkpoint_upload(request: Request):
    denied = _ensure_offline(request)
    if denied is not None:
        return denied
    mount = mounted_file_from(request)
    if mount is None:
        return error_json(415, "A binary Check Point ZIP or TGZ upload is required.")
    path, form = mount
    from fwmigrate.collection.source_limits import checkpoint_intake_bytes

    limit = checkpoint_intake_bytes(request.app.state.config["MAX_SOURCE_BYTES"])
    size = path.stat().st_size
    if not 0 < size <= limit:
        return error_json(413, "Check Point backup exceeds the upload limit or has no length.")
    encoded_name = request.headers.get("x-source-filename") or str(form.get("filename") or "")
    try:
        name = _backup_basename(unquote(encoded_name, errors="strict")) if encoded_name else None
    except UnicodeError:
        name = None
    if encoded_name and not name and not encoded_name.lower().endswith(_CHECKPOINT_BACKUP_SUFFIXES):
        return error_json(400, "Invalid backup filename.")
    try:
        from fwmigrate.application.source.intake import SourceIntakeService
        from fwmigrate.application.source.preview import SourcePreviewService
        from fwmigrate.collection.checkpoint.backup_archive import read_checkpoint_backup_bundle
        from fwmigrate.collection.snapshot import prepare_collected_bundle_data

        with open(path, "rb") as stream:
            collected, bundle = read_checkpoint_backup_bundle(stream)
        if name:
            collected = replace(collected, source_name=name)
        snapshot, validated, sanitized_bundle = prepare_collected_bundle_data(collected, bundle)
        deps = dependencies_from(request)
        entry = SourceIntakeService(deps).analyze_text(
            validated.vendor_id, validated.source_text,
            source_name=validated.source_name, collection_status=validated.status,
            evidence=snapshot, session_id=session_id_from(request), use_cache=True,
            parsed_source=sanitized_bundle,
        )
        return SourcePreviewService(deps).build_preview(entry, defer_details=True)
    except CollectionError as exc:
        return error_json(400, str(exc))
    except ValueError:
        return error_json(400, "Check Point backup evidence exceeds limits or is invalid.")


@router.post("/api/fmc-backup/upload")
async def fmc_upload(request: Request):
    denied = _ensure_offline(request)
    if denied is not None:
        return denied
    mount = mounted_file_from(request)
    if mount is None:
        return error_json(415, "A binary FMC TAR upload is required.")
    path, _ = mount
    from fwmigrate.application.source.cisco_ftd.fmc.backup.workspace import MAX_ARCHIVE_BYTES

    try:
        workspace = _fmc_workspace(request)
        return {
            "success": True,
            **workspace.stage_mounted(session_id_from(request), str(path), max_bytes=MAX_ARCHIVE_BYTES, operation=_fmc_operation(request)),
        }
    except CollectionError as exc:
        return error_json(400, str(exc))


@router.post("/api/fmc-backup/select")
async def fmc_select(request: Request, data: FmcWorkspaceRequest):
    denied = _ensure_offline(request)
    if denied is not None:
        return denied
    payload: dict[str, Any] = data.model_dump()
    archive_id, revision = payload.get("archive_id"), payload.get("revision")
    if not all(isinstance(v, str) and v.isascii() and v.isdecimal() and len(v) <= 20 for v in (archive_id, revision)):
        return error_json(400, "Select a valid archive group and revision.")
    cli_member = payload.get("cli_member")
    if cli_member is not None and (not isinstance(cli_member, str) or len(cli_member) > 4096):
        return error_json(400, "Invalid archived CLI selection.")
    try:
        op = _fmc_operation(request)
        entry = _fmc_workspace(request).select(session_id_from(request), data.backup_id, archive_id, revision, cli_member, operation=op)
        from fwmigrate.application.source.preview import SourcePreviewService

        return SourcePreviewService(dependencies_from(request)).build_preview(entry, defer_details=True)
    except CollectionError as exc:
        return error_json(400, str(exc))


@router.post("/api/fmc-backup/section")
async def fmc_section(request: Request, data: FmcWorkspaceRequest):
    denied = _ensure_offline(request)
    if denied is not None:
        return denied
    from fwmigrate.application.source.preview import SourcePreviewService, is_supported_preview_section

    payload = data.model_dump()
    section_name = payload.get("section")
    if not is_supported_preview_section("cisco_ftd", section_name):
        return error_json(400, "Unsupported FMC backup preview section.")
    try:
        entry = _fmc_workspace(request).analysis(session_id_from(request), data.backup_id, payload.get("backup_revision_token"))
        service = SourcePreviewService(dependencies_from(request))
        if "page" in payload:
            return service.build_section_page(entry, section_name, payload["page"])
        return service.build_section(entry, section_name)
    except (CollectionError, ValueError) as exc:
        return error_json(400, str(exc))


@router.post("/api/fmc-backup/overview")
async def fmc_overview(request: Request, data: FmcWorkspaceRequest):
    denied = _ensure_offline(request)
    if denied is not None:
        return denied
    from fwmigrate.application.diagnostics import DiagnosticsService

    try:
        entry = _fmc_workspace(request).analysis(session_id_from(request), data.backup_id, data.model_dump().get("backup_revision_token"))
        return DiagnosticsService().run_overview(entry)
    except CollectionError as exc:
        return error_json(400, str(exc))


@router.post("/api/fmc-backup/audit")
async def fmc_audit(request: Request, data: FmcWorkspaceRequest):
    denied = _ensure_offline(request)
    if denied is not None:
        return denied
    from fwmigrate.application.diagnostics import DiagnosticsService

    try:
        entry = _fmc_workspace(request).analysis(session_id_from(request), data.backup_id, data.model_dump().get("backup_revision_token"))
        return DiagnosticsService().run_security_audit(entry)
    except CollectionError as exc:
        return error_json(400, str(exc))


@router.post("/api/fmc-backup/excel")
async def fmc_excel(request: Request, data: FmcWorkspaceRequest):
    denied = _ensure_offline(request)
    if denied is not None:
        return denied
    release_export, busy = acquire_export_permit(request)
    if busy is not None:
        return busy
    output = None
    try:
        from fwmigrate.application.source.export import SourceExportService
        from fwmigrate.source_reporting import ExcelExportProfile

        payload = data.model_dump()
        try:
            profile = ExcelExportProfile(payload.get("excel_profile", "fast"))
        except (ValueError, TypeError):
            release_export()
            return error_json(400, "Invalid workbook profile.")
        entry = _fmc_workspace(request).analysis(session_id_from(request), data.backup_id, payload.get("backup_revision_token"))
        output = artifact_file_for_app(request.app.state.host_app)
        artifact = SourceExportService(dependencies_from(request)).export_excel(entry, profile=profile, output=output)
        output = None
        return stream_artifact_response(request, artifact, on_close=release_export)
    except CollectionError as exc:
        if output is not None:
            output.close()
        release_export()
        return error_json(400, str(exc))
    except BaseException:
        if output is not None:
            output.close()
        release_export()
        raise


@router.delete("/api/fmc-backup/{token}")
async def fmc_delete(request: Request, token: str):
    denied = _ensure_offline(request)
    if denied is not None:
        return denied
    _fmc_workspace(request).delete(session_id_from(request), token)
    return {"success": True}
