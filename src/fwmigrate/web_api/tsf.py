"""Flask routes for Palo Alto Technical Support File (TSF) archive exploration."""

from __future__ import annotations

import atexit
import io
import threading

from flask import jsonify, request, send_file

from fwmigrate.application.errors import AccessDeniedError, NotFoundError, SourceLimitError, ValidationError
from fwmigrate.application.tsf.ingestion import TsfBusyError
from fwmigrate.application.tsf import (
    TsfIngestionService,
    TsfJobTracker,
    TsfLogService,
    TsfSessionManager,
    evaluate_tsf_health,
    export_tsf_diagnostic_report,
    export_tsf_health_report,
    search_tsf_archive,
    search_tsf_events,
    search_tsf_file,
    smart_search_tsf,
)
from fwmigrate.web_support.request_controls import limit_export_response
from fwmigrate.web_support.request_source import _source_session_id


def _error_response(exc: Exception):
    if isinstance(exc, AccessDeniedError):
        return jsonify({"success": False, "error": str(exc)}), 403
    if isinstance(exc, NotFoundError):
        return jsonify({"success": False, "error": str(exc)}), 404
    if isinstance(exc, SourceLimitError):
        return jsonify({"success": False, "error": str(exc)}), 413
    return jsonify({"success": False, "error": str(exc)}), 400


def register_tsf_routes(app) -> None:
    """Register /api/tsf/* endpoints and app-owned job state on app."""
    shared_lock = threading.Lock()
    job_tracker = TsfJobTracker(lock=shared_lock)
    log_service_holder: list[TsfLogService] = []
    job_owners: dict[str, str] = {}
    session_owners: dict[str, str] = {}
    scan_owners: dict[str, str] = {}

    def _on_session_deleted(sid: str) -> None:
        session_owners.pop(sid, None)
        if log_service_holder:
            log_service_holder[0].drop_session_scans(sid)

    def _on_cleanup_all() -> None:
        job_owners.clear()
        session_owners.clear()
        scan_owners.clear()
        if log_service_holder:
            log_service_holder[0].clear()

    def _require_job_owner(job_id: str) -> None:
        caller = _source_session_id()
        with shared_lock:
            owner = job_owners.get(job_id)
        if owner is not None and owner != caller:
            raise AccessDeniedError("Access denied for this TSF job.")

    def _require_session_owner(session_id: str) -> None:
        if not session_id:
            return
        caller = _source_session_id()
        with shared_lock:
            owner = session_owners.get(session_id)
        if owner is not None and owner != caller:
            raise AccessDeniedError("Access denied for this TSF session.")

    def _require_scan_owner(scan_id: str) -> None:
        if not scan_id:
            return
        caller = _source_session_id()
        with shared_lock:
            owner = scan_owners.get(scan_id)
        if owner is not None and owner != caller:
            raise AccessDeniedError("Access denied for this TSF scan.")

    sessions = TsfSessionManager(
        sessions_root_provider=lambda: app.config.get("TSF_SESSIONS_DIR"),
        lock=shared_lock,
        on_session_deleted=_on_session_deleted,
        on_cleanup_all=_on_cleanup_all,
    )
    log_service = TsfLogService(sessions, lock=shared_lock)
    log_service_holder.append(log_service)
    ingestion = TsfIngestionService(
        sessions,
        job_tracker,
        max_concurrent_jobs=max(1, int(app.config.get("MAX_CONCURRENT_TSF_JOBS", 1))),
    )

    app.extensions["tsf_jobs"] = job_tracker.jobs
    app.extensions["tsf_jobs_lock"] = shared_lock
    app.extensions["tsf_active_sessions"] = sessions.active_sessions
    app.extensions["tsf_log_scans"] = log_service.log_scans

    atexit.register(sessions.cleanup_all)
    app.extensions["tsf_cleanup_all"] = sessions.cleanup_all

    @app.route("/api/tsf/upload", methods=["POST"])
    def tsf_upload():
        if "file" not in request.files:
            return jsonify({"success": False, "error": "A TSF (.zip, .tgz, .tar.gz) file is required."}), 400
        uploaded = request.files["file"]
        owner = _source_session_id()
        try:
            payload = ingestion.start_upload(
                filename=uploaded.filename or "",
                stream=uploaded.stream,
                max_zip_mb=int(app.config.get("TSF_MAX_ZIP_MB", 500)),
                ttl_hours=float(app.config.get("TSF_SESSION_TTL_HOURS", 6)),
            )
            if owner and payload.get("job_id"):
                with shared_lock:
                    job_owners[payload["job_id"]] = owner
            return jsonify(payload), 202
        except TsfBusyError as exc:
            resp = jsonify({"success": False, "error": str(exc), "error_code": "tsf_busy"})
            resp.status_code = 429
            resp.headers["Retry-After"] = "5"
            return resp
        except (ValidationError, SourceLimitError) as exc:
            return _error_response(exc)
        except RuntimeError:
            return jsonify({"success": False, "error": "Failed to stage uploaded TSF archive."}), 500

    @app.route("/api/tsf/progress/<job_id>", methods=["GET"])
    def tsf_progress(job_id: str):
        try:
            _require_job_owner(job_id)
            prog = job_tracker.get_job(job_id)
            tsf_sid = prog.get("session_id")
            if tsf_sid:
                with shared_lock:
                    owner = job_owners.get(job_id) or _source_session_id()
                    if owner:
                        session_owners.setdefault(tsf_sid, owner)
            return jsonify(prog)
        except (ValidationError, NotFoundError, AccessDeniedError) as exc:
            return _error_response(exc)

    @app.route("/api/tsf/status", methods=["GET"])
    def tsf_status():
        try:
            sid = request.args.get("session_id", "")
            _require_session_owner(sid)
            return jsonify(sessions.get_status(sid))
        except (ValidationError, NotFoundError, AccessDeniedError) as exc:
            return _error_response(exc)

    @app.route("/api/tsf/files", methods=["GET"])
    def tsf_files():
        try:
            sid = request.args.get("session_id", "")
            _require_session_owner(sid)
            return jsonify(sessions.list_files(sid))
        except (ValidationError, NotFoundError, AccessDeniedError) as exc:
            return _error_response(exc)

    @app.route("/api/tsf/tree", methods=["GET"])
    def tsf_tree():
        try:
            sid = request.args.get("session_id", "")
            _require_session_owner(sid)
            return jsonify(sessions.list_tree(sid, request.args.get("path", "")))
        except (ValidationError, NotFoundError, AccessDeniedError) as exc:
            return _error_response(exc)

    @app.route("/api/tsf/file", methods=["GET"])
    def tsf_file():
        try:
            page = max(0, int(request.args.get("page", "0")))
            jump_line = max(0, int(request.args.get("jump_line", "0")))
        except ValueError:
            return jsonify({"success": False, "error": "Invalid page or line number."}), 400
        try:
            sid = request.args.get("session_id", "")
            _require_session_owner(sid)
            return jsonify(
                sessions.preview_file(
                    sid,
                    request.args.get("path", ""),
                    page=page,
                    jump_line=jump_line,
                )
            )
        except (ValidationError, NotFoundError, AccessDeniedError) as exc:
            return _error_response(exc)

    @app.route("/api/tsf/file/search", methods=["GET"])
    def tsf_file_search():
        try:
            max_matches = max(1, min(500, int(request.args.get("max_matches", "200"))))
        except ValueError:
            return jsonify({"success": False, "error": "Invalid max_matches value."}), 400
        try:
            sid = request.args.get("session_id", "")
            _require_session_owner(sid)
            idx = sessions.require_index(sid)
            return jsonify(
                search_tsf_file(
                    idx,
                    request.args.get("path", ""),
                    query=request.args.get("q", ""),
                    max_matches=max_matches,
                )
            )
        except (ValidationError, NotFoundError, AccessDeniedError) as exc:
            return _error_response(exc)

    @app.route("/api/tsf/search", methods=["GET"])
    def tsf_search():
        try:
            sid = request.args.get("session_id", "")
            _require_session_owner(sid)
            idx = sessions.require_index(sid)
            return jsonify(
                search_tsf_archive(
                    idx,
                    mode=request.args.get("mode", "filename"),
                    query=request.args.get("q", ""),
                )
            )
        except (ValidationError, NotFoundError, AccessDeniedError) as exc:
            return _error_response(exc)

    @app.route("/api/tsf/download", methods=["GET"])
    def tsf_download():
        try:
            sid = request.args.get("session_id", "")
            _require_session_owner(sid)
            resolved, download_name = sessions.resolve_download_file(
                sid,
                request.args.get("path", ""),
            )
            return send_file(
                resolved,
                as_attachment=True,
                download_name=download_name,
                mimetype="application/octet-stream",
            )
        except (ValidationError, NotFoundError, AccessDeniedError) as exc:
            return _error_response(exc)

    @app.route("/api/tsf/session/<session_id>", methods=["DELETE"])
    def tsf_delete_session(session_id: str):
        try:
            _require_session_owner(session_id)
            sessions.delete_session(session_id)
            return jsonify({"success": True})
        except (ValidationError, AccessDeniedError) as exc:
            return _error_response(exc)

    @app.route("/api/tsf/smart-search", methods=["POST"])
    def tsf_smart_search():
        payload = request.get_json(silent=True, cache=False) or {}
        try:
            sid = str(payload.get("session_id") or "")
            _require_session_owner(sid)
            idx = sessions.require_index(sid)
            try:
                context = max(0, min(20, int(payload.get("context", 5))))
            except (TypeError, ValueError):
                context = 5
            return jsonify(
                smart_search_tsf(
                    idx,
                    query=str(payload.get("query") or ""),
                    mode=str(payload.get("mode") or "Any keyword"),
                    scope=str(payload.get("scope") or "All files"),
                    path_filter=str(payload.get("path_filter") or ""),
                    context=context,
                )
            )
        except (ValidationError, NotFoundError, AccessDeniedError) as exc:
            return _error_response(exc)

    @app.route("/api/tsf/health", methods=["GET"])
    def tsf_health():
        try:
            sid = request.args.get("session_id", "")
            _require_session_owner(sid)
            idx = sessions.require_index(sid)
            return jsonify(evaluate_tsf_health(idx))
        except (ValidationError, NotFoundError, AccessDeniedError) as exc:
            return _error_response(exc)

    @app.route("/api/tsf/health/export", methods=["POST"])
    @limit_export_response
    def tsf_health_export():
        payload = request.get_json(silent=True, cache=False) or {}
        try:
            sid = str(payload.get("session_id") or "")
            _require_session_owner(sid)
            idx = sessions.require_index(sid)
            artifact = export_tsf_health_report(
                idx,
                fmt=str(payload.get("format") or "excel"),
                customer=str(payload.get("customer") or ""),
            )
            return send_file(
                io.BytesIO(artifact.content),
                as_attachment=True,
                download_name=artifact.filename,
                mimetype=artifact.mimetype,
            )
        except (ValidationError, NotFoundError, AccessDeniedError) as exc:
            return _error_response(exc)

    @app.route("/api/tsf/events/search", methods=["POST"])
    def tsf_events_search():
        payload = request.get_json(silent=True, cache=False) or {}
        try:
            sid = str(payload.get("session_id") or "")
            _require_session_owner(sid)
            idx = sessions.require_index(sid)
            path_filter = str(payload.get("path_filter") if payload.get("path_filter") is not None else "show_log_system")
            query = str(payload.get("query") if payload.get("query") is not None else "critical,error,warning,failed")
            return jsonify(search_tsf_events(idx, path_filter=path_filter, query=query))
        except (ValidationError, NotFoundError, AccessDeniedError) as exc:
            return _error_response(exc)

    @app.route("/api/tsf/logs/analyze", methods=["POST"])
    def tsf_logs_analyze():
        uploaded = request.files.get("file")
        owner = _source_session_id()
        try:
            if uploaded and uploaded.filename:
                max_mb = int(app.config.get("MAX_UPLOAD_MB", 500 if app.config.get("WEB_MODE") == "local" else 50))
                sid = str(request.form.get("session_id") or "")
                _require_session_owner(sid)
                result = log_service.analyze_uploaded_stream(
                    filename=uploaded.filename,
                    stream=uploaded.stream,
                    max_upload_mb=max_mb,
                    session_id=sid,
                )
            else:
                payload = request.get_json(silent=True, cache=False) or {}
                sid = str(payload.get("session_id") or "")
                _require_session_owner(sid)
                result = log_service.analyze_session_file(
                    sid,
                    str(payload.get("rel_path") or ""),
                )
            if owner and result.get("scan_id"):
                with shared_lock:
                    scan_owners[result["scan_id"]] = owner
            return jsonify(result)
        except (ValidationError, NotFoundError, AccessDeniedError, SourceLimitError) as exc:
            return _error_response(exc)

    @app.route("/api/tsf/logs/rows", methods=["GET"])
    def tsf_logs_rows():
        cats_param = request.args.get("categories")
        lvls_param = request.args.get("levels")
        categories = (
            set(cats_param.split(","))
            if cats_param is not None and cats_param != ""
            else (set() if cats_param == "" else None)
        )
        levels = (
            set(lvls_param.split(","))
            if lvls_param is not None and lvls_param != ""
            else (set() if lvls_param == "" else None)
        )
        view = request.args.get("view", "timeline").strip().lower()
        try:
            page = max(1, int(request.args.get("page", "1")))
            page_size = max(1, min(500, int(request.args.get("page_size", "250" if view == "timeline" else "100"))))
        except ValueError:
            return jsonify({"success": False, "error": "Invalid pagination parameter."}), 400
        try:
            scan_id = request.args.get("scan_id", "")
            _require_scan_owner(scan_id)
            return jsonify(
                log_service.query_rows(
                    scan_id,
                    categories=categories,
                    levels=levels,
                    query=request.args.get("q", ""),
                    view=view,
                    page=page,
                    page_size=page_size,
                )
            )
        except (NotFoundError, AccessDeniedError) as exc:
            return _error_response(exc)

    @app.route("/api/tsf/logs/export", methods=["POST"])
    @limit_export_response
    def tsf_logs_export():
        payload = request.get_json(silent=True, cache=False) or {}
        try:
            scan_id = str(payload.get("scan_id") or "")
            _require_scan_owner(scan_id)
            rows = log_service.get_scan_rows(scan_id)
            cats = set(payload["categories"]) if isinstance(payload.get("categories"), list) else None
            lvls = set(payload["levels"]) if isinstance(payload.get("levels"), list) else None
            artifact = export_tsf_diagnostic_report(
                rows,
                categories=cats,
                levels=lvls,
                query=str(payload.get("query") or ""),
                fmt=str(payload.get("format") or "excel"),
                customer=str(payload.get("customer") or ""),
            )
            return send_file(
                io.BytesIO(artifact.content),
                as_attachment=True,
                download_name=artifact.filename,
                mimetype=artifact.mimetype,
            )
        except (ValidationError, NotFoundError, AccessDeniedError) as exc:
            return _error_response(exc)
