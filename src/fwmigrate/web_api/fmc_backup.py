"""Loopback-only experimental FMC TAR intake and selected-revision reporting."""
from __future__ import annotations

import atexit
from functools import wraps
import logging

from flask import jsonify, request
from werkzeug.exceptions import HTTPException

from fwmigrate.collection.contracts import CollectionError
from fwmigrate.infrastructure.artifact_storage import (
    ArtifactSizeLimitError, ArtifactStorageBusyError, artifact_file_for_app,
)
from fwmigrate.web_support.downloads import artifact_response
from fwmigrate.web_support.request_controls import limit_export_response, offline_backup_access_allowed
from fwmigrate.web_support.request_source import _source_session_id, build_app_dependencies

_LOGGER = logging.getLogger(__name__)


def register_fmc_backup_routes(app):
    browser = bool(app.config.get("BROWSER_RUNTIME"))
    workspace = None
    operations = None

    def initialize_workspace():
        nonlocal workspace, operations
        if workspace is not None:
            return
        from fwmigrate.application.source.cisco_ftd.fmc.backup.workspace import BackupWorkspace
        from fwmigrate.application.source.cisco_ftd.fmc.backup.operation import BackupOperations

        operations = BackupOperations()
        workspace = BackupWorkspace(
            threaded_expiry=(app.config["EXECUTION_MODE"] == "threaded"),
            staging_root=app.config.get("FMC_STAGING_DIR"),
        )
        app.extensions["fmc_backup_workspace"] = workspace
        atexit.register(workspace.clear)

    # Preserve desktop initialization and defer the browser-only workspace until
    # an authorized FMC request. Hosted mode never constructs the workspace.
    if app.config.get("WEB_MODE") == "local" and not browser:
        initialize_workspace()

    def local_only(fn):
        @wraps(fn)
        def guarded(*args, **kwargs):
            if not offline_backup_access_allowed(app):
                return jsonify(success=False, error="FMC backup reading is available only in an offline processing runtime."), 403
            try:
                initialize_workspace()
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
                _LOGGER.error("FMC backup request failed on %s (%s)", request.url_rule.rule, type(exc).__name__)
                return jsonify(success=False, error="FMC backup processing failed."), 500
        return guarded

    def payload():
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or not isinstance(data.get("backup_id"), str):
            raise CollectionError("Invalid FMC backup workspace request.")
        return data

    def operation():
        progress = request.environ.get("fwmigrate.browser_progress")
        if browser and progress is not None:
            from fwmigrate.application.source.cisco_ftd.fmc.backup.operation import BackupOperation
            return BackupOperation(_source_session_id(), progress=progress)
        token = request.headers.get("X-FMC-Operation")
        if token is None:
            return None
        op = operations.get(_source_session_id(), token)
        op.check()
        return op

    @app.post("/api/fmc-backup/operation")
    @local_only
    def start_operation():
        return jsonify(success=True, operation_id=operations.start(_source_session_id()))

    @app.get("/api/fmc-backup/operation/<token>")
    @local_only
    def operation_progress(token):
        response = jsonify(success=True, **operations.get(_source_session_id(), token).snapshot())
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.delete("/api/fmc-backup/operation/<token>")
    @local_only
    def finish_operation(token):
        operations.finish(_source_session_id(), token)
        return jsonify(success=True)

    @app.post("/api/fmc-backup/open-local")
    @local_only
    def open_local():
        consume = request.environ.get("fwmigrate.consume_fmc_file")
        if not request.environ.get("fwmigrate.authenticated_desktop") or not callable(consume):
            return jsonify(success=False, error="Native FMC file selection is unavailable."), 403
        data = request.get_json(silent=True)
        token = data.get("file_token") if isinstance(data, dict) else None
        if not isinstance(token, str) or len(token) != 32:
            raise CollectionError("Invalid native FMC file token.")
        op = operation()
        selected = consume(token)
        if selected is None:
            raise CollectionError("Native FMC file selection expired or changed.")
        path, identity = selected
        from fwmigrate.application.source.cisco_ftd.fmc.backup.workspace import MAX_ARCHIVE_BYTES

        return jsonify(success=True, **workspace.stage_mounted(
            _source_session_id(), path, max_bytes=MAX_ARCHIVE_BYTES,
            expected_identity=identity, operation=op))

    @app.post("/api/fmc-backup/upload")
    @local_only
    def upload():
        from fwmigrate.application.source.cisco_ftd.fmc.backup.workspace import MAX_ARCHIVE_BYTES

        mounted = request.environ.get("fwmigrate.browser_mount") if browser else None
        if mounted:
            return jsonify(success=True, **workspace.stage_mounted(
                _source_session_id(), mounted, max_bytes=MAX_ARCHIVE_BYTES,
                operation=operation()))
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
                token=request.headers.get("X-FMC-Upload"), operation=operation()))
        return jsonify(success=True, **workspace.stage(_source_session_id(), request.stream, size, operation=operation()))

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
        op = operation()
        entry = workspace.select(_source_session_id(), data["backup_id"], archive_id, revision, cli_member,
                                 operation=op)
        if op is not None:
            op.update("preparing preview", None)
        from fwmigrate.application.source.preview import SourcePreviewService

        result = SourcePreviewService(build_app_dependencies()).build_preview(entry, defer_details=True)
        if op is not None:
            op.check()
        return jsonify(result)

    @app.post("/api/fmc-backup/section")
    @local_only
    def section():
        from fwmigrate.application.source.preview import SourcePreviewService, is_supported_preview_section

        data = payload()
        section_name = data.get("section")
        if not is_supported_preview_section("cisco_ftd", section_name):
            raise CollectionError("Unsupported FMC backup preview section.")
        entry = workspace.analysis(_source_session_id(), data["backup_id"], data.get("backup_revision_token"))
        service = SourcePreviewService(build_app_dependencies())
        if 'page' in data:
            try:
                return jsonify(service.build_section_page(entry, section_name, data['page']))
            except ValueError as exc:
                raise CollectionError(str(exc)) from None
        return jsonify(service.build_section(entry, section_name))

    @app.post("/api/fmc-backup/overview")
    @local_only
    def overview():
        from fwmigrate.application.diagnostics import DiagnosticsService

        data = payload()
        entry = workspace.analysis(_source_session_id(), data["backup_id"], data.get("backup_revision_token"))
        return jsonify(DiagnosticsService().run_overview(entry))

    @app.post("/api/fmc-backup/audit")
    @local_only
    def audit():
        from fwmigrate.application.diagnostics import DiagnosticsService

        data = payload()
        entry = workspace.analysis(_source_session_id(), data["backup_id"], data.get("backup_revision_token"))
        return jsonify(DiagnosticsService().run_security_audit(entry))

    @app.post("/api/fmc-backup/excel")
    @local_only
    @limit_export_response
    def excel():
        from fwmigrate.application.source.export import SourceExportService
        from fwmigrate.source_reporting import ExcelExportProfile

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
