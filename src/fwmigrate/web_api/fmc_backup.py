"""Loopback-only experimental FMC TAR intake and selected-revision reporting."""
from __future__ import annotations

from functools import wraps
import logging

from flask import jsonify, request
from werkzeug.exceptions import HTTPException

from fwmigrate.application.source.export import SourceExportService
from fwmigrate.application.source.preview import SourcePreviewService, is_supported_preview_section
from fwmigrate.collection.contracts import CollectionError
from fwmigrate.infrastructure.artifact_storage import (
    ArtifactSizeLimitError, ArtifactStorageBusyError, artifact_file_for_app,
)
from fwmigrate.source_reporting import ExcelExportProfile
from fwmigrate.web_support.downloads import artifact_response
from fwmigrate.web_support.request_controls import limit_export_response, live_device_access_allowed
from fwmigrate.web_support.request_source import _source_session_id, build_app_dependencies

_LOGGER = logging.getLogger(__name__)


def register_fmc_backup_routes(app):
    # Avoid importing FTD parsing and creating any workspace in hosted mode.
    if app.config.get("WEB_MODE") == "local":
        from fwmigrate.application.source.fmc_backup_workspace import BackupWorkspace

        workspace = BackupWorkspace()
        app.extensions["fmc_backup_workspace"] = workspace
    else:
        workspace = None

    def local_only(fn):
        @wraps(fn)
        def guarded(*args, **kwargs):
            if workspace is None or not live_device_access_allowed(app):
                return jsonify(success=False, error="FMC backup reading is available only in Local / Desktop mode."), 403
            try:
                return fn(*args, **kwargs)
            except CollectionError as exc:
                return jsonify(success=False, error=str(exc)), 400
            except ArtifactSizeLimitError:
                return jsonify(success=False, error="FMC workbook exceeds export limits."), 413
            except ArtifactStorageBusyError:
                return jsonify(success=False, error="Workbook export storage is busy."), 429
            except HTTPException:
                raise
            except Exception as exc:
                _LOGGER.exception("FMC backup request failed on %s (%s)", request.path, type(exc).__name__)
                return jsonify(success=False, error="FMC backup processing failed."), 500
        return guarded

    def payload():
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or not isinstance(data.get("backup_id"), str):
            raise CollectionError("Invalid FMC backup workspace request.")
        return data

    @app.post("/api/fmc-backup/upload")
    @local_only
    def upload():
        from fwmigrate.application.source.fmc_backup_workspace import MAX_ARCHIVE_BYTES

        if request.mimetype != "application/octet-stream":
            return jsonify(success=False, error="A binary FMC TAR upload is required."), 415
        size = request.content_length
        if size is None or not 0 < size <= MAX_ARCHIVE_BYTES:
            return jsonify(success=False, error="FMC backup exceeds the archive size limit or has no length."), 413
        if "X-FMC-Total" in request.headers or "X-FMC-Offset" in request.headers or "X-FMC-Upload" in request.headers:
            total = request.headers.get("X-FMC-Total", type=int)
            offset = request.headers.get("X-FMC-Offset", type=int)
            if total is None or offset is None or size > 32 * 1024**2:
                raise CollectionError("Invalid FMC upload range.")
            return jsonify(success=True, **workspace.stage(
                _source_session_id(), request.stream, size, total=total, offset=offset,
                token=request.headers.get("X-FMC-Upload")))
        return jsonify(success=True, **workspace.stage(_source_session_id(), request.stream, size))

    @app.post("/api/fmc-backup/select")
    @local_only
    def select():
        data = payload()
        archive_id, revision = data.get("archive_id"), data.get("revision")
        if not all(isinstance(value, str) and value.isascii() and value.isdecimal() and len(value) <= 20
                   for value in (archive_id, revision)):
            raise CollectionError("Select a valid archive group and revision.")
        cli_member = data.get("cli_member")
        if cli_member is not None and (not isinstance(cli_member, str) or len(cli_member) > 4096):
            raise CollectionError("Invalid archived CLI selection.")
        entry = workspace.select(_source_session_id(), data["backup_id"], archive_id, revision, cli_member)
        result = SourcePreviewService(build_app_dependencies()).build_preview(entry, defer_details=True)
        return jsonify(result)

    @app.post("/api/fmc-backup/section")
    @local_only
    def section():
        data = payload()
        section_name = data.get("section")
        if not is_supported_preview_section("cisco_ftd", section_name):
            raise CollectionError("Unsupported FMC backup preview section.")
        entry = workspace.analysis(_source_session_id(), data["backup_id"], data.get("backup_revision_token"))
        return jsonify(SourcePreviewService(build_app_dependencies()).build_section(entry, section_name))

    @app.post("/api/fmc-backup/excel")
    @local_only
    @limit_export_response
    def excel():
        data = payload()
        try:
            profile = ExcelExportProfile(data.get("excel_profile", "fast"))
        except (ValueError, TypeError):
            raise CollectionError("Invalid workbook profile.") from None
        entry = workspace.analysis(_source_session_id(), data["backup_id"], data.get("backup_revision_token"))
        output = artifact_file_for_app(app)
        try:
            artifact = SourceExportService(build_app_dependencies()).export_excel(entry, profile=profile, output=output)
            return artifact_response(artifact)
        except BaseException:
            output.close()
            raise

    @app.delete("/api/fmc-backup/<token>")
    @local_only
    def delete(token):
        workspace.delete(_source_session_id(), token)
        return jsonify(success=True)
