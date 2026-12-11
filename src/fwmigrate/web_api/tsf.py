"""Flask routes for Palo Alto Technical Support File (TSF) archive exploration."""

from __future__ import annotations

import atexit
import io
from pathlib import Path
from typing import TYPE_CHECKING, Any
import uuid

from flask import current_app, jsonify, request, send_file

from fwmigrate.application.tsf import TsfApplicationError, TsfApplicationService
from fwmigrate.web_support.request_controls import limit_export_response

if TYPE_CHECKING:
    from fwmigrate.tsf.indexer import IndexState

_SEARCH_LIMIT = 300
_SUPPORTED_TSF_SUFFIXES: tuple[str, ...] = (".tar.gz", ".tgz", ".zip")


def _tsf_suffix(filename: str) -> str | None:
    lowered = filename.lower()
    for suffix in _SUPPORTED_TSF_SUFFIXES:
        if lowered.endswith(suffix):
            return suffix
    return None


def _sessions_root(app=None) -> Path:
    target = app if app is not None else current_app
    configured = target.config.get("TSF_SESSIONS_DIR")
    if configured:
        return Path(configured)
    from fwmigrate.tsf.extractor import DEFAULT_SESSIONS_ROOT

    return DEFAULT_SESSIONS_ROOT


def _require_tsf_index(session_id: str) -> tuple[IndexState | None, tuple[Any, int] | None]:
    from fwmigrate.tsf.extractor import is_valid_session_id
    from fwmigrate.tsf.indexer import get_index

    if not is_valid_session_id(session_id):
        return None, (jsonify({"success": False, "error": "Invalid TSF session ID."}), 400)
    idx = get_index(session_id)
    if idx is None:
        return None, (jsonify({"success": False, "error": "TSF session expired or not found."}), 404)
    return idx, None


def register_tsf_routes(app) -> None:
    """Register /api/tsf/* endpoints and app-owned job state on app."""
    sessions_root = _sessions_root(app)
    tsf_service = TsfApplicationService(
        sessions_root=sessions_root,
        max_zip_mb=int(app.config.get("TSF_MAX_ZIP_MB", 500)),
        ttl_hours=float(app.config.get("TSF_SESSION_TTL_HOURS", 6)),
    )
    jobs = tsf_service.jobs
    jobs_lock = tsf_service.jobs_lock
    active_sessions = tsf_service.active_sessions
    log_scans = tsf_service.log_scans
    app.extensions["tsf_application_service"] = tsf_service
    app.extensions["tsf_jobs"] = jobs
    app.extensions["tsf_jobs_lock"] = jobs_lock
    app.extensions["tsf_active_sessions"] = active_sessions
    app.extensions["tsf_log_scans"] = log_scans

    atexit.register(tsf_service.close)
    app.extensions["tsf_cleanup_all"] = tsf_service.close

    @app.route("/api/tsf/upload", methods=["POST"])
    def tsf_upload():
        if "file" not in request.files:
            return jsonify({"success": False, "error": "A TSF (.zip, .tgz, .tar.gz) file is required."}), 400
        uploaded = request.files["file"]
        raw_name = Path(uploaded.filename or "").name
        suffix = _tsf_suffix(raw_name) if raw_name else None
        if suffix is None:
            return jsonify({"success": False, "error": "Upload must be a .zip, .tgz, or .tar.gz TSF archive."}), 400

        max_zip_mb = tsf_service.max_zip_mb
        max_zip_bytes = max_zip_mb * 1024 * 1024
        sessions_root.mkdir(parents=True, exist_ok=True)

        tmp_zip = sessions_root / f"_upload_{uuid.uuid4().hex}{suffix}"
        total_written = 0
        try:
            with tmp_zip.open("wb") as out_fh:
                while True:
                    chunk = uploaded.stream.read(1024 * 1024)
                    if not chunk:
                        break
                    total_written += len(chunk)
                    if total_written > max_zip_bytes:
                        raise ValueError("oversized_tsf")
                    out_fh.write(chunk)
        except ValueError:
            tmp_zip.unlink(missing_ok=True)
            return (
                jsonify({
                    "success": False,
                    "error": f"TSF archive exceeds the {max_zip_mb} MB upload limit.",
                }),
                413,
            )
        except OSError:
            tmp_zip.unlink(missing_ok=True)
            return jsonify({"success": False, "error": "Failed to stage uploaded TSF archive."}), 500

        if total_written == 0:
            tmp_zip.unlink(missing_ok=True)
            return jsonify({"success": False, "error": "The uploaded archive is empty."}), 400

        try:
            result = tsf_service.submit_archive(tmp_zip, raw_name, delete_source=True)
        except TsfApplicationError as exc:
            tmp_zip.unlink(missing_ok=True)
            return jsonify({"success": False, "error": str(exc)}), exc.status
        return jsonify(result), 202

    @app.route("/api/tsf/progress/<job_id>", methods=["GET"])
    def tsf_progress(job_id: str):
        try:
            return jsonify(tsf_service.progress(job_id))
        except TsfApplicationError as exc:
            return jsonify({"success": False, "error": str(exc)}), exc.status

    @app.route("/api/tsf/status", methods=["GET"])
    def tsf_status():
        session_id = request.args.get("session_id", "")
        try:
            return jsonify(tsf_service.status(session_id))
        except TsfApplicationError as exc:
            return jsonify({"success": False, "error": str(exc)}), exc.status

    @app.route("/api/tsf/files", methods=["GET"])
    def tsf_files():
        session_id = request.args.get("session_id", "")
        try:
            return jsonify(tsf_service.files(session_id))
        except TsfApplicationError as exc:
            return jsonify({"success": False, "error": str(exc)}), exc.status

    @app.route("/api/tsf/tree", methods=["GET"])
    def tsf_tree():
        session_id = request.args.get("session_id", "")
        rel_path = request.args.get("path", "")
        try:
            return jsonify(tsf_service.tree(session_id, rel_path))
        except TsfApplicationError as exc:
            return jsonify({"success": False, "error": str(exc)}), exc.status

    @app.route("/api/tsf/file", methods=["GET"])
    def tsf_file():
        session_id = request.args.get("session_id", "")
        rel_path = request.args.get("path", "")
        try:
            return jsonify(tsf_service.preview_file(
                session_id, rel_path, request.args.get("page", "0"), request.args.get("jump_line", "0")
            ))
        except TsfApplicationError as exc:
            return jsonify({"success": False, "error": str(exc)}), exc.status

    @app.route("/api/tsf/file/search", methods=["GET"])
    def tsf_file_search():
        session_id = request.args.get("session_id", "")
        rel_path = request.args.get("path", "")
        q = request.args.get("q", "").strip()
        try:
            return jsonify(tsf_service.search_file(session_id, rel_path, q, request.args.get("max_matches", "200")))
        except TsfApplicationError as exc:
            return jsonify({"success": False, "error": str(exc)}), exc.status

    @app.route("/api/tsf/search", methods=["GET"])
    def tsf_search():
        session_id = request.args.get("session_id", "")
        mode = request.args.get("mode", "filename").strip().lower()
        query = request.args.get("q", "").strip()
        try:
            return jsonify(tsf_service.search(session_id, mode, query))
        except TsfApplicationError as exc:
            return jsonify({"success": False, "error": str(exc)}), exc.status

    @app.route("/api/tsf/download", methods=["GET"])
    def tsf_download():
        session_id = request.args.get("session_id", "")
        rel_path = request.args.get("path", "")
        try:
            path, name = tsf_service.resolve_download_file(session_id, rel_path)
            return send_file(
                path,
                as_attachment=True,
                download_name=name,
                mimetype="application/octet-stream",
            )
        except TsfApplicationError as exc:
            return jsonify({"success": False, "error": str(exc)}), exc.status

    @app.route("/api/tsf/session/<session_id>", methods=["DELETE"])
    def tsf_delete_session(session_id: str):
        try:
            return jsonify(tsf_service.delete_session(session_id))
        except TsfApplicationError as exc:
            return jsonify({"success": False, "error": str(exc)}), exc.status

    @app.route("/api/tsf/smart-search", methods=["POST"])
    def tsf_smart_search():
        payload = request.get_json(silent=True, cache=False) or {}
        try:
            return jsonify(tsf_service.smart_search(
                str(payload.get("session_id") or ""), payload.get("query", ""),
                mode=payload.get("mode", "Any keyword"), scope=payload.get("scope", "All files"),
                path_filter=payload.get("path_filter", ""), context=payload.get("context", 5),
            ))
        except TsfApplicationError as exc:
            return jsonify({"success": False, "error": str(exc)}), exc.status

    @app.route("/api/tsf/health", methods=["GET"])
    def tsf_health():
        session_id = request.args.get("session_id", "")
        try:
            return jsonify(tsf_service.health(session_id))
        except TsfApplicationError as exc:
            return jsonify({"success": False, "error": str(exc)}), exc.status

    @app.route("/api/tsf/health/export", methods=["POST"])
    @limit_export_response
    def tsf_health_export():
        payload = request.get_json(silent=True, cache=False) or {}
        session_id = str(payload.get("session_id") or "")
        try:
            data, filename, mime = tsf_service.export_health(
                session_id, fmt=payload.get("format", "excel"), customer=payload.get("customer", "")
            )
            return send_file(io.BytesIO(data), as_attachment=True, download_name=filename, mimetype=mime)
        except TsfApplicationError as exc:
            return jsonify({"success": False, "error": str(exc)}), exc.status

    @app.route("/api/tsf/events/search", methods=["POST"])
    def tsf_events_search():
        payload = request.get_json(silent=True, cache=False) or {}
        try:
            return jsonify(tsf_service.events_search(
                str(payload.get("session_id") or ""),
                path_filter=payload.get("path_filter", "show_log_system"),
                query=payload.get("query", "critical,error,warning,failed"),
            ))
        except TsfApplicationError as exc:
            return jsonify({"success": False, "error": str(exc)}), exc.status

    @app.route("/api/tsf/logs/analyze", methods=["POST"])
    def tsf_logs_analyze():
        uploaded = request.files.get("file")
        if uploaded and uploaded.filename:
            raw_name = Path(uploaded.filename).name
            max_mb = int(app.config.get("MAX_UPLOAD_MB", 500 if app.config.get("WEB_MODE") == "local" else 50))
            max_bytes = max_mb * 1024 * 1024
            raw_bytes = uploaded.stream.read(max_bytes + 1)
            if len(raw_bytes) > max_bytes:
                return jsonify({"success": False, "error": f"Diagnostic file exceeds {max_mb} MB limit."}), 413
            session_id = str(request.form.get("session_id") or "")
            try:
                return jsonify(tsf_service.analyze_logs(
                    session_id=session_id, filename=raw_name, file_bytes=raw_bytes,
                ))
            except TsfApplicationError as exc:
                return jsonify({"success": False, "error": str(exc)}), exc.status
        else:
            payload = request.get_json(silent=True, cache=False) or {}
            session_id = str(payload.get("session_id") or "")
            rel_path = str(payload.get("rel_path") or "")
            try:
                return jsonify(tsf_service.analyze_logs(session_id=session_id, rel_path=rel_path))
            except TsfApplicationError as exc:
                return jsonify({"success": False, "error": str(exc)}), exc.status

    @app.route("/api/tsf/logs/rows", methods=["GET"])
    def tsf_logs_rows():
        cats_param = request.args.get("categories")
        lvls_param = request.args.get("levels")
        try:
            return jsonify(tsf_service.log_rows(
                request.args.get("scan_id", ""), categories=cats_param, levels=lvls_param,
                query=request.args.get("q", ""), view=request.args.get("view", "timeline"),
                page=request.args.get("page", "1"), page_size=request.args.get("page_size"),
            ))
        except TsfApplicationError as exc:
            return jsonify({"success": False, "error": str(exc)}), exc.status

    @app.route("/api/tsf/logs/export", methods=["POST"])
    @limit_export_response
    def tsf_logs_export():
        payload = request.get_json(silent=True, cache=False) or {}
        categories = payload.get("categories") if isinstance(payload.get("categories"), list) else None
        levels = payload.get("levels") if isinstance(payload.get("levels"), list) else None
        try:
            data, filename, mime = tsf_service.export_logs(
                str(payload.get("scan_id") or ""), categories=categories, levels=levels,
                query=str(payload.get("query") or ""), fmt=payload.get("format", "excel"),
                customer=payload.get("customer", ""),
            )
            return send_file(io.BytesIO(data), as_attachment=True, download_name=filename, mimetype=mime)
        except TsfApplicationError as exc:
            return jsonify({"success": False, "error": str(exc)}), exc.status
