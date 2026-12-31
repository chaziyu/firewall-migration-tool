"""FastAPI router for Domain 6: Check Point and FMC offline backup archives."""

from __future__ import annotations

import atexit
from dataclasses import replace
import os
from typing import Any
from urllib.parse import unquote

from fastapi import APIRouter, Request
from pydantic import BaseModel, ConfigDict, Field

from fwmigrate.collection.contracts import CollectionError
from fwmigrate.infrastructure.artifact_storage import artifact_file_for_app
from fwmigrate.web_asgi import dependencies_from, session_id_from
from fwmigrate.web_support.asgi_transport import (
    acquire_export_permit,
    error_json,
    is_multipart_request,
    json_fast_response,
    mounted_file_from,
    read_upload_bytes,
    run_blocking,
    stream_artifact_response,
)
from fwmigrate.web_support.request_controls import is_offline_backup_allowed

router = APIRouter()
_CHECKPOINT_BACKUP_SUFFIXES = (".zip", ".tgz", ".tar.gz")


def _backup_basename(value: object) -> str | None:
    if not isinstance(value, str) or not value or len(value) > 255:
        return None
    if any(ord(c) < 32 or ord(c) == 127 for c in value) or "/" in value or "\\" in value or ":" in value:
        return None
    return value if value.lower().endswith(_CHECKPOINT_BACKUP_SUFFIXES) else None


class FmcRevisionRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")
    backup_id: str
    backup_revision_token: str | None = None


class FmcSelectRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")
    backup_id: str
    archive_id: str = Field(pattern=r"^[0-9]{1,20}$")
    revision: str = Field(pattern=r"^[0-9]{1,20}$")
    cli_member: str | None = Field(default=None, max_length=4096)


class FmcSectionRequest(FmcRevisionRequest):
    section: str
    page: dict[str, Any] | None = None


class FmcExcelRequest(FmcRevisionRequest):
    excel_profile: str = "fast"


def _require_offline(request: Request) -> None:
    remote_addr = request.client.host if request.client else None
    host_header = request.headers.get("host") or request.url.netloc
    if not is_offline_backup_allowed(
        request.app.state.config, remote_addr=remote_addr, host_url=f"{request.url.scheme}://{host_header}/",
    ):
        from fwmigrate.application.errors import AccessDeniedError

        raise AccessDeniedError("Offline backup reading is available only in an offline processing runtime.")


def _fmc_workspace(request: Request):
    _require_offline(request)
    extensions = request.app.state.extensions
    workspace = extensions.get("fmc_backup_workspace")
    if workspace is not None:
        return workspace
    from fwmigrate.application.source.cisco_ftd.fmc.backup.workspace import BackupWorkspace

    workspace = BackupWorkspace(
        threaded_expiry=(request.app.state.config["EXECUTION_MODE"] == "threaded"),
        staging_root=request.app.state.config.get("FMC_STAGING_DIR"),
    )
    extensions["fmc_backup_workspace"] = workspace
    atexit.register(workspace.clear)
    return workspace


def _fmc_operations(request: Request):
    extensions = request.app.state.extensions
    ops = extensions.get("fmc_backup_operations")
    if ops is None:
        from fwmigrate.application.source.cisco_ftd.fmc.backup.operation import BackupOperations

        ops = BackupOperations()
        extensions["fmc_backup_operations"] = ops
    return ops


def _fmc_operation(request: Request):
    progress = request.scope.get("fwmigrate.browser_progress")
    if request.app.state.config.get("BROWSER_RUNTIME") and progress is not None:
        from fwmigrate.application.source.cisco_ftd.fmc.backup.operation import BackupOperation

        return BackupOperation(session_id_from(request), progress=progress)
    token = request.headers.get("x-fmc-operation")
    if token is None:
        return None
    op = _fmc_operations(request).get(session_id_from(request), token)
    op.check()
    return op


@router.post("/api/fmc-backup/operation")
async def fmc_start_operation(request: Request):
    _require_offline(request)
    return {"success": True, "operation_id": _fmc_operations(request).start(session_id_from(request))}


@router.get("/api/fmc-backup/operation/{token}")
async def fmc_operation_progress(request: Request, token: str):
    _require_offline(request)
    try:
        return {"success": True, **_fmc_operations(request).get(session_id_from(request), token).snapshot()}
    except CollectionError as exc:
        return error_json(400, str(exc))


@router.delete("/api/fmc-backup/operation/{token}")
async def fmc_finish_operation(request: Request, token: str):
    _require_offline(request)
    _fmc_operations(request).finish(session_id_from(request), token)
    return {"success": True}


@router.post("/api/fmc-backup/open-local")
async def fmc_open_local(request: Request):
    workspace = _fmc_workspace(request)
    consume = request.scope.get("fwmigrate.consume_fmc_file")
    if not request.scope.get("fwmigrate.authenticated_desktop") or not callable(consume):
        return error_json(403, "Native FMC file selection is unavailable.")
    body = await request.json()
    token = body.get("file_token") if isinstance(body, dict) else None
    if not isinstance(token, str) or len(token) != 32:
        return error_json(400, "Invalid native FMC file token.")
    selected = consume(token)
    if selected is None:
        return error_json(400, "Native FMC file selection expired or changed.")
    path, identity = selected
    from fwmigrate.application.source.cisco_ftd.fmc.backup.workspace import MAX_ARCHIVE_BYTES

    try:
        return {"success": True, **workspace.stage_mounted(session_id_from(request), path, max_bytes=MAX_ARCHIVE_BYTES, expected_identity=identity, operation=_fmc_operation(request))}
    except CollectionError as exc:
        return error_json(400, str(exc))


@router.post("/api/checkpoint-backup/open-local")
async def checkpoint_open_local(request: Request):
    _require_offline(request)
    consume = request.scope.get("fwmigrate.consume_local_file")
    if not request.scope.get("fwmigrate.authenticated_desktop") or not callable(consume):
        return error_json(403, "Native Check Point file selection is unavailable.")
    from fwmigrate.collection.source_limits import checkpoint_intake_bytes
    from fwmigrate.web_support.file_source import open_local_file_token

    body = await request.json()
    token = body.get("file_token") if isinstance(body, dict) else None
    limit = checkpoint_intake_bytes(request.app.state.config["MAX_SOURCE_BYTES"])
    try:
        with open_local_file_token(token, consume, max_bytes=limit, allowed_suffixes=_CHECKPOINT_BACKUP_SUFFIXES) as (path, stream):
            from fwmigrate.application.source.intake import SourceIntakeService
            from fwmigrate.application.source.preview import SourcePreviewService
            from fwmigrate.collection.checkpoint.backup_archive import read_checkpoint_backup_bundle
            from fwmigrate.collection.snapshot import prepare_collected_bundle_data

            collected, bundle = read_checkpoint_backup_bundle(stream)
            name = _backup_basename(path.name)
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
    except PermissionError:
        return error_json(403, "Native Check Point file selection is unavailable.")
    except CollectionError as exc:
        return error_json(400, str(exc))
    except ValueError:
        return error_json(400, "Check Point backup evidence exceeds limits or is invalid.")


@router.post("/api/checkpoint-backup/upload")
async def checkpoint_upload(request: Request):
    _require_offline(request)
    from fwmigrate.collection.source_limits import checkpoint_intake_bytes

    limit = checkpoint_intake_bytes(request.app.state.config["MAX_SOURCE_BYTES"])
    mount = mounted_file_from(request)
    raw_bytes: bytes | None = None
    encoded_name = request.headers.get("x-source-filename") or ""
    if mount is not None:
        path, form = mount
        if not 0 < path.stat().st_size <= limit:
            return error_json(413, "Check Point backup exceeds the upload limit or has no length.")
        encoded_name = encoded_name or str(form.get("filename") or "")
    elif is_multipart_request(request):
        form = await request.form()
        upload = form.get("file")
        if upload is None or not hasattr(upload, "read"):
            return error_json(415, "A binary Check Point ZIP or TGZ upload is required.")
        encoded_name = encoded_name or str(getattr(upload, "filename", None) or form.get("filename") or "")
        try:
            raw_bytes = await read_upload_bytes(upload, max_bytes=limit)
        finally:
            await upload.close()
        if not raw_bytes:
            return error_json(413, "Check Point backup exceeds the upload limit or has no length.")
    else:
        buf = bytearray()
        async for chunk in request.stream():
            if len(buf) + len(chunk) > limit:
                return error_json(413, "Check Point backup exceeds the upload limit or has no length.")
            buf.extend(chunk)
        if not buf:
            return error_json(415, "A binary Check Point ZIP or TGZ upload is required.")
        raw_bytes = bytes(buf)

    try:
        name = _backup_basename(unquote(encoded_name, errors="strict")) if encoded_name else None
    except UnicodeError:
        name = None
    if encoded_name and not name:
        return error_json(400, "Invalid backup filename.")
    try:
        import io
        from fwmigrate.application.source.intake import SourceIntakeService
        from fwmigrate.application.source.preview import SourcePreviewService
        from fwmigrate.collection.checkpoint.backup_archive import read_checkpoint_backup_bundle
        from fwmigrate.collection.snapshot import prepare_collected_bundle_data

        if mount is not None:
            with open(mount[0], "rb") as stream:
                collected, bundle = read_checkpoint_backup_bundle(stream)
        else:
            collected, bundle = read_checkpoint_backup_bundle(io.BytesIO(raw_bytes or b""))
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
    workspace = _fmc_workspace(request)
    from fwmigrate.application.source.cisco_ftd.fmc.backup.workspace import MAX_ARCHIVE_BYTES

    mount = mounted_file_from(request)
    if mount is not None:
        path, _ = mount
        try:
            return {"success": True, **workspace.stage_mounted(session_id_from(request), str(path), max_bytes=MAX_ARCHIVE_BYTES, operation=_fmc_operation(request))}
        except CollectionError as exc:
            return error_json(400, str(exc))

    import tempfile
    from pathlib import Path as _Path

    tmp_path = None
    try:
        fd, tmp_name = tempfile.mkstemp(prefix="fmc-upload-", suffix=".tar")
        tmp_path = _Path(tmp_name)
        written = 0
        with os.fdopen(fd, "wb") as out:
            if is_multipart_request(request):
                form = await request.form()
                upload = form.get("file")
                if upload is None or not hasattr(upload, "read"):
                    return error_json(415, "A binary FMC TAR upload is required.")
                try:
                    while chunk := await upload.read(64 * 1024):
                        written += len(chunk)
                        if written > MAX_ARCHIVE_BYTES:
                            return error_json(413, "FMC backup exceeds the upload limit.")
                        out.write(chunk)
                finally:
                    await upload.close()
            else:
                async for chunk in request.stream():
                    written += len(chunk)
                    if written > MAX_ARCHIVE_BYTES:
                        return error_json(413, "FMC backup exceeds the upload limit.")
                    out.write(chunk)
        if written == 0:
            return error_json(415, "A binary FMC TAR upload is required.")
        raw_total = request.headers.get("x-fmc-total")
        raw_offset = request.headers.get("x-fmc-offset")
        upload_token = request.headers.get("x-fmc-upload")
        total = int(raw_total) if raw_total is not None and raw_total.isdecimal() else None
        offset = int(raw_offset) if raw_offset is not None and raw_offset.isdecimal() else 0
        with open(tmp_path, "rb") as stream:
            return {
                "success": True,
                **workspace.stage(
                    session_id_from(request),
                    stream,
                    written,
                    total=total,
                    offset=offset,
                    token=upload_token,
                    operation=_fmc_operation(request),
                ),
            }
    except CollectionError as exc:
        return error_json(400, str(exc))
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass


@router.post("/api/fmc-backup/select")
async def fmc_select(request: Request, data: FmcSelectRequest):
    workspace = _fmc_workspace(request)
    try:
        def _exec():
            entry = workspace.select(session_id_from(request), data.backup_id, data.archive_id, data.revision, data.cli_member, operation=_fmc_operation(request))
            from fwmigrate.application.source.preview import SourcePreviewService

            return SourcePreviewService(dependencies_from(request)).build_preview(entry, defer_details=True)

        return json_fast_response(await run_blocking(request, _exec))
    except CollectionError as exc:
        return error_json(400, str(exc))


@router.post("/api/fmc-backup/section")
async def fmc_section(request: Request, data: FmcSectionRequest):
    workspace = _fmc_workspace(request)
    from fwmigrate.application.source.preview import SourcePreviewService, is_supported_preview_section

    if not is_supported_preview_section("cisco_ftd", data.section):
        return error_json(400, "Unsupported FMC backup preview section.")
    try:
        def _exec():
            entry = workspace.analysis(session_id_from(request), data.backup_id, data.backup_revision_token)
            service = SourcePreviewService(dependencies_from(request))
            return service.build_section_page(entry, data.section, data.page) if data.page is not None else service.build_section(entry, data.section)

        return json_fast_response(await run_blocking(request, _exec))
    except (CollectionError, ValueError) as exc:
        return error_json(400, str(exc))


@router.post("/api/fmc-backup/overview")
async def fmc_overview(request: Request, data: FmcRevisionRequest):
    workspace = _fmc_workspace(request)
    from fwmigrate.application.diagnostics import DiagnosticsService

    try:
        return json_fast_response(await run_blocking(
            request,
            lambda: DiagnosticsService().run_overview(workspace.analysis(session_id_from(request), data.backup_id, data.backup_revision_token)),
        ))
    except CollectionError as exc:
        return error_json(400, str(exc))


@router.post("/api/fmc-backup/audit")
async def fmc_audit(request: Request, data: FmcRevisionRequest):
    workspace = _fmc_workspace(request)
    from fwmigrate.application.diagnostics import DiagnosticsService

    try:
        return json_fast_response(await run_blocking(
            request,
            lambda: DiagnosticsService().run_security_audit(workspace.analysis(session_id_from(request), data.backup_id, data.backup_revision_token)),
        ))
    except CollectionError as exc:
        return error_json(400, str(exc))


@router.post("/api/fmc-backup/excel")
async def fmc_excel(request: Request, data: FmcExcelRequest):
    workspace = _fmc_workspace(request)
    release_export, busy = acquire_export_permit(request)
    if busy is not None:
        return busy
    output = None
    try:
        from fwmigrate.application.source.export import SourceExportService
        from fwmigrate.source_reporting import ExcelExportProfile

        try:
            profile = ExcelExportProfile(data.excel_profile)
        except (ValueError, TypeError):
            release_export()
            return error_json(400, "Invalid workbook profile.")

        def _build():
            nonlocal output
            entry = workspace.analysis(session_id_from(request), data.backup_id, data.backup_revision_token)
            output = artifact_file_for_app(request.app.state)
            artifact_local = SourceExportService(dependencies_from(request)).export_excel(entry, profile=profile, output=output)
            output = None
            return artifact_local

        artifact = await run_blocking(request, _build)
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
    _fmc_workspace(request).delete(session_id_from(request), token)
    return {"success": True}
