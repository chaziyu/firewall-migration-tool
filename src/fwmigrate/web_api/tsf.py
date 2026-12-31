"""Flask routes for Palo Alto Technical Support File (TSF) archive exploration."""

from __future__ import annotations

import atexit
from contextlib import ExitStack
import threading
from pathlib import Path

from flask import jsonify, request, send_file

from fwmigrate.application.errors import AccessDeniedError, NotFoundError, SourceLimitError, ValidationError
from fwmigrate.web_support.downloads import artifact_response
from fwmigrate.web_support.request_controls import limit_export_response
from fwmigrate.web_support.request_source import _source_session_id


from fwmigrate.web_support.public_errors import map_application_error


def _error_response(exc: Exception):
    status, error_code, message = map_application_error(exc)
    return jsonify({"success": False, "error_code": error_code, "error": message}), status


def register_tsf_routes(app) -> None:
    """Register /api/tsf/* endpoints and app-owned job state on app."""
    browser = bool(app.config.get('BROWSER_RUNTIME'))
    shared_lock = threading.Lock()
    job_tracker = sessions = log_service = ingestion = None
    log_service_holder = []
    job_owners: dict[str, str] = {}
    session_owners: dict[str, str] = {}
    session_info: dict[str, dict] = {}
    scan_owners: dict[str, str] = {}

    def _on_session_deleted(sid: str) -> None:
        session_owners.pop(sid, None)
        session_info.pop(sid, None)
        if log_service_holder:
            log_service_holder[0].drop_session_scans(sid)

    def _on_cleanup_all() -> None:
        job_owners.clear()
        session_owners.clear()
        session_info.clear()
        scan_owners.clear()
        if browser:
            job_tracker.jobs.clear()
        if log_service_holder:
            log_service_holder[0].clear()

    def _require_job_owner(job_id: str) -> None:
        caller = _source_session_id()
        with shared_lock:
            owner = job_owners.get(job_id)
        if owner is not None and owner != caller:
            raise AccessDeniedError("Access denied for this TSF job.")

    def _require_session_owner(session_id: str, *, touch: bool = True) -> None:
        if not session_id:
            return
        caller = _source_session_id()
        with shared_lock:
            owner = session_owners.get(session_id)
        if owner is not None and owner != caller:
            raise AccessDeniedError("Access denied for this TSF session.")
        if touch:
            sessions.touch_session(session_id, owner=owner)
        if request.method != "DELETE":
            readers = request.environ.setdefault("fwmigrate.tsf_readers", ExitStack())
            readers.enter_context(sessions.pin_session(session_id))
            if not browser:
                storage = sessions.require_index(session_id).storage
                if storage is not None:
                    # Both sides of a comparison must remain readable until the request finishes.
                    try:
                        readers.enter_context(storage.reading())
                    except OSError as exc:
                        raise ValidationError("TSF archive changed or expired. Select it again.") from exc

    @app.teardown_request
    def release_tsf_readers(_error):
        readers = request.environ.pop("fwmigrate.tsf_readers", None)
        if readers is not None:
            readers.close()

    def _require_scan_owner(scan_id: str) -> None:
        if not scan_id:
            return
        caller = _source_session_id()
        with shared_lock:
            owner = scan_owners.get(scan_id)
        if owner is not None and owner != caller:
            raise AccessDeniedError("Access denied for this TSF scan.")

    def initialize_services():
        nonlocal job_tracker, sessions, log_service, ingestion
        if sessions is not None:
            return
        from fwmigrate.application.tsf import TsfIngestionService, TsfJobTracker, TsfLogService, TsfSessionManager

        job_tracker = TsfJobTracker(lock=shared_lock)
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
            max_concurrent_jobs=int(app.config["MAX_CONCURRENT_TSF_JOBS"]),
            threaded=(app.config["EXECUTION_MODE"] == "threaded"),
            parallel_search=bool(app.config["PARALLEL_PROCESSING"]),
            extraction_limits=app.config["TSF_EXTRACTION_LIMITS"],
        )

        app.extensions["tsf_jobs"] = job_tracker.jobs
        app.extensions["tsf_job_tracker"] = job_tracker
        app.extensions["tsf_session_manager"] = sessions
        app.extensions["tsf_jobs_lock"] = shared_lock
        app.extensions["tsf_active_sessions"] = sessions.active_sessions
        app.extensions["tsf_log_scans"] = log_service.log_scans

        atexit.register(sessions.cleanup_all)
        app.extensions["tsf_cleanup_all"] = sessions.cleanup_all

    def _asgi_start_upload(filename, *, owner, mounted_path=None, stream=None, progress=None):
        initialize_services()
        from fwmigrate.application.tsf.ingestion import TsfBusyError

        extract_budget = None
        max_active = app.config.get("TSF_MAX_ACTIVE_SESSIONS")
        retained_budget = app.config.get("TSF_RETAINED_BYTES_BUDGET")
        if max_active is not None or retained_budget is not None:
            sessions.prune_missing_sessions()
            if max_active is not None and len(sessions.active_sessions) >= int(max_active):
                raise TsfBusyError("Close an existing TSF archive before opening another.")
            if retained_budget is not None:
                remaining = int(retained_budget) - sessions.retained_bytes()
                if remaining <= 0:
                    raise SourceLimitError("TSF extraction budget exhausted. Close an archive first.")
                extract_budget = min(int(app.config["TSF_MAX_EXTRACT_BYTES"]), remaining)
        payload = ingestion.start_upload(
            filename=filename, stream=stream, mounted_path=mounted_path, progress=progress,
            extract_budget=extract_budget,
            max_zip_mb=int(app.config["TSF_MAX_ZIP_MB"]),
            ttl_hours=float(app.config.get("TSF_SESSION_TTL_HOURS", 6)),
        )
        if owner and payload.get("job_id"):
            with shared_lock:
                job_owners[payload["job_id"]] = owner
        if browser:
            prog = job_tracker.get_job(payload["job_id"])
            sid = prog.get("session_id")
            if sid:
                with shared_lock:
                    session_owners[sid] = owner
                    session_info[sid] = {"filename": prog.get("filename"), "skipped_count": prog.get("skipped_count", 0)}
                sessions.set_owner(sid, owner)
        return payload

    def _asgi_resolve_download(session_id: str, path: str, *, caller: str | None):
        initialize_services()
        if session_id:
            with shared_lock:
                owner = session_owners.get(session_id)
            if owner is not None and owner != caller:
                raise AccessDeniedError("Access denied for this TSF session.")
            sessions.touch_session(session_id, owner=owner)
        readers = ExitStack()
        try:
            if session_id:
                readers.enter_context(sessions.pin_session(session_id))
            resolved, download_name = sessions.resolve_download_file(session_id, path)
            return resolved, download_name, readers
        except BaseException:
            readers.close()
            raise

    def _asgi_context():
        initialize_services()
        return {
            "lock": shared_lock,
            "job_tracker": job_tracker,
            "sessions": sessions,
            "log_service": log_service,
            "job_owners": job_owners,
            "session_owners": session_owners,
            "session_info": session_info,
            "scan_owners": scan_owners,
        }

    app.extensions["tsf_asgi_bridge"] = {
        "ensure_initialized": initialize_services,
        "start_upload": _asgi_start_upload,
        "resolve_download": _asgi_resolve_download,
        "context": _asgi_context,
    }

    if not browser:
        initialize_services()

    @app.before_request
    def tsf_export_format_guard():
        if request.path in {"/api/tsf/health/export", "/api/tsf/logs/export", "/api/tsf/tac/export"}:
            payload = request.get_json(silent=True) or {}
            if isinstance(payload, dict) and str(payload.get('format') or 'excel').lower() not in app.config.get('TSF_EXPORT_FORMATS', ()):
                return jsonify(success=False, error_code='invalid_input',
                               error='This export format is not available in this runtime.'), 400
        if browser and request.endpoint and request.endpoint.startswith("tsf_"):
            initialize_services()

    @app.post("/api/tsf/open-local")
    def tsf_open_local():
        consume = request.environ.get("fwmigrate.consume_tsf_file")
        if (browser or app.config.get("WEB_MODE") != "local"
                or not request.environ.get("fwmigrate.authenticated_desktop") or not callable(consume)):
            return jsonify(success=False, error="Native TSF file selection is unavailable."), 403
        data = request.get_json(silent=True)
        token = data.get("file_token") if isinstance(data, dict) else None
        selected = consume(token) if isinstance(token, str) and len(token) == 32 else None
        if selected is None:
            return jsonify(success=False, error="TSF selection expired or changed. Select the archive again."), 400
        return _start_tsf(selected[0].name, desktop_source=selected)

    @app.route("/api/tsf/upload", methods=["POST"])
    def tsf_upload():
        mounted = request.environ.get("fwmigrate.browser_mount") if browser else None
        uploaded = request.files.get("file") if not mounted else None
        if not mounted and uploaded is None:
            return jsonify({"success": False, "error": "A TSF (.zip, .tgz, .tar.gz) file is required."}), 400
        if mounted:
            name = request.environ.get("fwmigrate.browser_form", {}).get("filename", "")
            return _start_tsf(name, mounted_path=Path(mounted))
        return _start_tsf(uploaded.filename or "", stream=uploaded.stream)

    def _start_tsf(filename, *, stream=None, mounted_path=None, desktop_source=None):
        from fwmigrate.application.tsf.ingestion import TsfBusyError

        owner = _source_session_id()
        try:
            extract_budget = None
            max_active = app.config.get("TSF_MAX_ACTIVE_SESSIONS")
            retained_budget = app.config.get("TSF_RETAINED_BYTES_BUDGET")
            if max_active is not None or retained_budget is not None:
                sessions.prune_missing_sessions()
                if max_active is not None and len(sessions.active_sessions) >= int(max_active):
                    raise TsfBusyError("Close an existing TSF archive before opening another.")
                if retained_budget is not None:
                    remaining = int(retained_budget) - sessions.retained_bytes()
                    if remaining <= 0:
                        raise SourceLimitError("TSF extraction budget exhausted. Close an archive first.")
                    extract_budget = min(int(app.config["TSF_MAX_EXTRACT_BYTES"]), remaining)
            payload = ingestion.start_upload(
                filename=filename, stream=stream, mounted_path=mounted_path, desktop_source=desktop_source,
                progress=request.environ.get("fwmigrate.browser_progress") if browser else None,
                extract_budget=extract_budget,
                max_zip_mb=int(app.config["TSF_MAX_ZIP_MB"]),
                ttl_hours=float(app.config.get("TSF_SESSION_TTL_HOURS", 6)),
            )
            if owner and payload.get("job_id"):
                with shared_lock:
                    job_owners[payload["job_id"]] = owner
            if browser:
                prog = job_tracker.get_job(payload["job_id"])
                sid = prog.get("session_id")
                if sid:
                    with shared_lock:
                        session_owners[sid] = owner
                        session_info[sid] = {"filename": prog.get("filename"), "skipped_count": prog.get("skipped_count", 0)}
                    sessions.set_owner(sid, owner)
            return jsonify(payload), 202
        except TsfBusyError as exc:
            resp = jsonify({"success": False, "error": str(exc), "error_code": "tsf_busy"})
            resp.status_code = 429
            resp.headers["Retry-After"] = "5"
            return resp
        except (ValidationError, SourceLimitError) as exc:
            return _error_response(exc)
        except (RuntimeError, OSError):
            return jsonify(success=False, error="Failed to open TSF archive."), 500

    @app.route("/api/tsf/progress/<job_id>", methods=["GET"])
    def tsf_progress(job_id: str):
        try:
            _require_job_owner(job_id)
            prog = job_tracker.get_job(job_id)
            tsf_sid = prog.get("session_id")
            if tsf_sid:
                with shared_lock:
                    owner = job_owners.get(job_id) or _source_session_id()
                    if tsf_sid in sessions.active_sessions:
                        session_info.setdefault(tsf_sid, {"filename": prog.get("filename"),
                                                          "skipped_count": prog.get("skipped_count", 0)})
                    if owner and tsf_sid in sessions.active_sessions:
                        session_owners.setdefault(tsf_sid, owner)
                sessions.set_owner(tsf_sid, owner)
            return jsonify(prog)
        except (ValidationError, NotFoundError, AccessDeniedError) as exc:
            return _error_response(exc)

    @app.route("/api/tsf/status", methods=["GET"])
    def tsf_status():
        try:
            sid = request.args.get("session_id", "")
            _require_session_owner(sid, touch=False)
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
        from fwmigrate.application.tsf.search import search_tsf_file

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
        from fwmigrate.application.tsf.search import search_tsf_archive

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
            response = send_file(
                resolved,
                as_attachment=True,
                download_name=download_name,
                mimetype="application/octet-stream",
            )
            readers = request.environ.pop("fwmigrate.tsf_readers", None)
            if readers is not None:
                # The WSGI server streams the file after Flask tears down the request.
                from werkzeug.wsgi import ClosingIterator

                response.response = ClosingIterator(response.response, readers.close)
            return response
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
        from fwmigrate.application.tsf.search import smart_search_tsf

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

    @app.route("/api/tsf/timeline", methods=["POST"])
    def tsf_timeline():
        from fwmigrate.application.tsf.investigation import investigate_incident

        payload = request.get_json(silent=True, cache=False) or {}
        try:
            if not isinstance(payload, dict):
                raise ValidationError("Invalid timeline request.")
            sid = str(payload.get("session_id") or "")
            _require_session_owner(sid)
            return jsonify(investigate_incident(sessions.require_index(sid), categories=payload.get("categories"),
                                                start=payload.get("start", "") if payload.get("start") is not None else "",
                                                end=payload.get("end", "") if payload.get("end") is not None else "",
                                                continuation=payload.get("continuation"), source=payload.get("source")))
        except (ValidationError, NotFoundError, AccessDeniedError) as exc:
            return _error_response(exc)

    @app.route("/api/tsf/scenario", methods=["POST"])
    def tsf_scenario():
        from fwmigrate.application.tsf.investigation import investigate_log_scenario

        payload = request.get_json(silent=True, cache=False) or {}
        try:
            if not isinstance(payload, dict):
                raise ValidationError("Invalid investigation request.")
            sid = str(payload.get("session_id") or "")
            _require_session_owner(sid)
            return jsonify(investigate_log_scenario(
                sessions.require_index(sid), kind=payload.get("kind"), filters=payload.get("filters"),
                start=payload.get("start") or "", end=payload.get("end") or "",
                continuation=payload.get("continuation"), source=payload.get("source"),
            ))
        except (ValidationError, NotFoundError, AccessDeniedError) as exc:
            return _error_response(exc)

    @app.route("/api/tsf/overview", methods=["GET"])
    def tsf_overview():
        from fwmigrate.application.tsf.overview import evaluate_tsf_overview

        try:
            sid = request.args.get("session_id", "")
            _require_session_owner(sid)
            return jsonify(evaluate_tsf_overview(sessions.require_index(sid), inspect=request.args.get("inspect") == "1"))
        except (ValidationError, NotFoundError, AccessDeniedError) as exc:
            return _error_response(exc)

    @app.route("/api/tsf/coverage", methods=["POST"])
    def tsf_log_coverage():
        from fwmigrate.application.tsf.search import check_tsf_log_coverage

        payload = request.get_json(silent=True, cache=False) or {}
        try:
            if not isinstance(payload, dict):
                raise ValidationError("Invalid coverage request.")
            sid = str(payload.get("session_id") or "")
            _require_session_owner(sid)
            return jsonify(check_tsf_log_coverage(sessions.require_index(sid), continuation=payload.get("continuation")))
        except (ValueError, ValidationError, NotFoundError, AccessDeniedError) as exc:
            return _error_response(exc)

    @app.route("/api/tsf/health", methods=["GET"])
    def tsf_health():
        from fwmigrate.application.tsf.health import evaluate_tsf_health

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
        from fwmigrate.application.tsf.export import export_tsf_health_report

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
            return artifact_response(artifact)
        except (ValidationError, NotFoundError, AccessDeniedError) as exc:
            return _error_response(exc)

    @app.route("/api/tsf/tac/preflight", methods=["POST"])
    def tsf_tac_preflight():
        from fwmigrate.application.tsf.export import preflight_tsf_tac_evidence

        payload = request.get_json(silent=True, cache=False)
        if not isinstance(payload, dict):
            return _error_response(ValidationError("Invalid report request."))
        try:
            sid = str(payload.get("session_id") or "")
            _require_session_owner(sid)
            return jsonify(preflight_tsf_tac_evidence(sessions.require_index(sid), payload.get("evidence", [])))
        except (ValidationError, NotFoundError, AccessDeniedError) as exc:
            return _error_response(exc)

    @app.route("/api/tsf/tac/export", methods=["POST"])
    @limit_export_response
    def tsf_tac_export():
        from fwmigrate.application.tsf.export import export_tsf_tac_report

        payload = request.get_json(silent=True, cache=False)
        if not isinstance(payload, dict):
            return _error_response(ValidationError("Invalid report request."))
        try:
            sid = str(payload.get("session_id") or "")
            _require_session_owner(sid)
            idx = sessions.require_index(sid)
            with shared_lock:
                info = dict(session_info.get(sid, {}))
            return artifact_response(export_tsf_tac_report(idx, payload, info))
        except (ValidationError, NotFoundError, AccessDeniedError) as exc:
            return _error_response(exc)

    @app.route("/api/tsf/network/investigate", methods=["POST"])
    def tsf_network_investigate():
        from fwmigrate.application.tsf.network import investigate_network

        payload = request.get_json(silent=True, cache=False)
        if not isinstance(payload, dict):
            return _error_response(ValidationError("Invalid investigation request."))
        try:
            sid = str(payload.get("session_id") or "")
            _require_session_owner(sid)
            return jsonify(investigate_network(sessions.require_index(sid), payload))
        except (ValidationError, NotFoundError, AccessDeniedError) as exc:
            return _error_response(exc)

    @app.route("/api/tsf/configuration", methods=["GET"])
    def tsf_configuration_catalog():
        from fwmigrate.application.tsf.configuration import configuration_catalog
        from fwmigrate.web_support.request_source import build_app_dependencies

        try:
            sid = request.args.get("session_id", "")
            _require_session_owner(sid)
            idx = sessions.require_index(sid)
            return jsonify({"success": True, **configuration_catalog(idx, build_app_dependencies().max_source_bytes)})
        except (ValidationError, NotFoundError, AccessDeniedError) as exc:
            return _error_response(exc)

    @app.route("/api/tsf/configuration/open", methods=["POST"])
    def tsf_configuration_open():
        from fwmigrate.application.tsf.configuration import open_configuration
        from fwmigrate.web_support.request_source import build_app_dependencies

        payload = request.get_json(silent=True, cache=False)
        if not isinstance(payload, dict):
            return _error_response(ValidationError("Invalid configuration request."))
        try:
            sid = str(payload.get("session_id") or "")
            _require_session_owner(sid)
            return jsonify(open_configuration(sessions.require_index(sid), payload.get("path"),
                                              build_app_dependencies(), _source_session_id()))
        except (ValidationError, NotFoundError, AccessDeniedError) as exc:
            return _error_response(exc)
        except (ValueError, SyntaxError):
            return _error_response(ValidationError("Invalid running configuration XML."))

    @app.route("/api/tsf/configuration/compare", methods=["POST"])
    def tsf_configuration_compare():
        from fwmigrate.application.tsf.configuration import compare_configurations
        from fwmigrate.web_support.request_source import build_app_dependencies

        payload = request.get_json(silent=True, cache=False)
        if not isinstance(payload, dict):
            return _error_response(ValidationError("Invalid comparison request."))
        try:
            first = str(payload.get("session_id") or "")
            second = str(payload.get("comparison_session_id") or "")
            _require_session_owner(first)
            _require_session_owner(second)
            if first == second:
                raise ValidationError("Select two separate TSF sessions.")
            return jsonify(compare_configurations(
                sessions.require_index(first), payload.get("path"),
                sessions.require_index(second), payload.get("comparison_path"),
                build_app_dependencies(), _source_session_id(),
            ))
        except (ValidationError, NotFoundError, AccessDeniedError) as exc:
            return _error_response(exc)
        except (ValueError, SyntaxError):
            return _error_response(ValidationError("Invalid running configuration XML."))

    @app.route("/api/tsf/events/search", methods=["POST"])
    def tsf_events_search():
        from fwmigrate.application.tsf.search import search_tsf_events

        payload = request.get_json(silent=True, cache=False) or {}
        try:
            sid = str(payload.get("session_id") or "")
            _require_session_owner(sid)
            idx = sessions.require_index(sid)
            path_filter = str(payload.get("path_filter") if payload.get("path_filter") is not None else "show_log_system")
            query = str(payload.get("query") if payload.get("query") is not None else "critical,error,warning,failed")
            return jsonify(search_tsf_events(
                idx, path_filter=path_filter, query=query,
                from_ts=payload.get("from_ts"), to_ts=payload.get("to_ts"), levels=payload.get("levels"),
                cursor=payload.get("cursor"),
            ))
        except (ValidationError, NotFoundError, AccessDeniedError) as exc:
            return _error_response(exc)

    @app.route("/api/tsf/logs/analyze", methods=["POST"])
    def tsf_logs_analyze():
        uploaded = request.files.get("file")
        owner = _source_session_id()
        try:
            if uploaded and uploaded.filename:
                max_mb = int(app.config["MAX_UPLOAD_MB"])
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
                    start=payload.get("start") if payload.get("start") is not None else "",
                    end=payload.get("end") if payload.get("end") is not None else "",
                    cursor=payload.get("cursor"),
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
        from fwmigrate.application.tsf.export import export_tsf_diagnostic_report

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
                content=payload.get("content", "findings"),
            )
            return artifact_response(artifact)
        except (ValidationError, NotFoundError, AccessDeniedError) as exc:
            return _error_response(exc)
