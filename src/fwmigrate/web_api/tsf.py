"""Flask routes for Palo Alto Technical Support File (TSF) archive exploration."""

from __future__ import annotations

import atexit
from collections import Counter, OrderedDict
from datetime import datetime
import io
from pathlib import Path
import re
import threading
from typing import TYPE_CHECKING, Any
import uuid

from flask import current_app, jsonify, request, send_file

from fwmigrate.web_support.request_controls import limit_export_response

if TYPE_CHECKING:
    from fwmigrate.tsf.indexer import IndexState

_MAX_TRACKED_JOBS = 64
_MAX_LOG_SCANS = 16
_SEARCH_LIMIT = 300
_SUPPORTED_TSF_SUFFIXES: tuple[str, ...] = (".tar.gz", ".tgz", ".zip")
_SUPPORTED_LOG_EXTENSIONS: tuple[str, ...] = (".txt", ".log", ".csv", ".out", ".zip", ".tar", ".tgz", ".gz")
_EVENT_TS_RE = re.compile(r"\b\d{4}[-/]\d{2}[-/]\d{2}[ T]\d{2}:\d{2}:\d{2}\b")
_EVENT_LVL_RE = re.compile(r"\b(critical|error|warning|warn|info|debug)\b", re.I)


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


def _resolve_session_dir(session_id: str) -> Path | None:
    from fwmigrate.tsf.extractor import is_valid_session_id

    if not is_valid_session_id(session_id):
        return None
    root = _sessions_root().resolve()
    candidate = (root / session_id).resolve()
    try:
        candidate.relative_to(root)
    except ValueError:
        return None
    return candidate if candidate.is_dir() else None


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
    jobs: dict[str, dict[str, Any]] = {}
    jobs_lock = threading.Lock()
    active_sessions: set[str] = set()
    log_scans: OrderedDict[str, dict[str, Any]] = OrderedDict()
    app.extensions["tsf_jobs"] = jobs
    app.extensions["tsf_jobs_lock"] = jobs_lock
    app.extensions["tsf_active_sessions"] = active_sessions
    app.extensions["tsf_log_scans"] = log_scans

    def _cleanup_on_exit() -> None:
        with jobs_lock:
            session_ids = list(active_sessions)
            active_sessions.clear()
            log_scans.clear()
        if not session_ids:
            return
        from fwmigrate.tsf.extractor import cleanup_session
        from fwmigrate.tsf.indexer import drop_index

        sessions_root = _sessions_root(app)
        for sid in session_ids:
            drop_index(sid)
            cleanup_session(sid, sessions_root=sessions_root)

    atexit.register(_cleanup_on_exit)
    app.extensions["tsf_cleanup_all"] = _cleanup_on_exit

    def _prune_jobs_locked() -> None:
        if len(jobs) <= _MAX_TRACKED_JOBS:
            return
        finished = [jid for jid, info in jobs.items() if info.get("status") != "running"]
        for jid in finished[: max(0, len(jobs) - _MAX_TRACKED_JOBS)]:
            jobs.pop(jid, None)

    @app.route("/api/tsf/upload", methods=["POST"])
    def tsf_upload():
        from fwmigrate.tsf.extractor import cleanup_old_sessions

        if "file" not in request.files:
            return jsonify({"success": False, "error": "A TSF (.zip, .tgz, .tar.gz) file is required."}), 400
        uploaded = request.files["file"]
        raw_name = Path(uploaded.filename or "").name
        suffix = _tsf_suffix(raw_name) if raw_name else None
        if suffix is None:
            return jsonify({"success": False, "error": "Upload must be a .zip, .tgz, or .tar.gz TSF archive."}), 400

        max_zip_mb = int(app.config.get("TSF_MAX_ZIP_MB", 500))
        max_zip_bytes = max_zip_mb * 1024 * 1024
        ttl_hours = float(app.config.get("TSF_SESSION_TTL_HOURS", 6))

        sessions_root = _sessions_root(app)
        cleanup_old_sessions(max_age_hours=ttl_hours, sessions_root=sessions_root)
        sessions_root.mkdir(parents=True, exist_ok=True)

        job_id = uuid.uuid4().hex
        tmp_zip = sessions_root / f"_upload_{job_id}{suffix}"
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

        with jobs_lock:
            _prune_jobs_locked()
            jobs[job_id] = {
                "status": "running",
                "progress": 0.0,
                "message": "Queued for extraction…",
                "filename": raw_name,
                "session_id": "",
                "total_files": 0,
                "skipped_count": 0,
                "error": "",
            }

        def _worker() -> None:
            from fwmigrate.tsf.extractor import cleanup_session, validate_and_extract
            from fwmigrate.tsf.indexer import build_file_index, drop_index, start_content_indexing

            def _on_progress(frac: float, msg: str) -> None:
                with jobs_lock:
                    job = jobs.get(job_id)
                    if job is not None:
                        job["progress"] = max(0.0, min(0.92, frac * 0.92))
                        job["message"] = msg

            try:
                result = validate_and_extract(
                    tmp_zip,
                    progress_cb=_on_progress,
                    max_zip_mb=max_zip_mb,
                    sessions_root=sessions_root,
                )
            except Exception as exc:
                with jobs_lock:
                    job = jobs.get(job_id)
                    if job is not None:
                        job["status"] = "error"
                        job["progress"] = 1.0
                        job["error"] = str(exc) or "TSF extraction failed."
                return
            finally:
                try:
                    tmp_zip.unlink(missing_ok=True)
                except OSError:
                    pass

            if not result.success or result.session_path is None:
                with jobs_lock:
                    job = jobs.get(job_id)
                    if job is not None:
                        job["status"] = "error"
                        job["progress"] = 1.0
                        job["error"] = result.error or "TSF extraction failed."
                return

            with jobs_lock:
                job = jobs.get(job_id)
                if job is not None:
                    job["progress"] = 0.95
                    job["message"] = "Building file directory index…"

            try:
                build_file_index(result.session_id, result.session_path)
                start_content_indexing(result.session_id)
            except Exception as exc:
                drop_index(result.session_id)
                cleanup_session(result.session_id, sessions_root=sessions_root)
                with jobs_lock:
                    job = jobs.get(job_id)
                    if job is not None:
                        job["status"] = "error"
                        job["progress"] = 1.0
                        job["error"] = str(exc) or "Failed to index TSF archive."
                return

            with jobs_lock:
                active_sessions.add(result.session_id)
                job = jobs.get(job_id)
                if job is not None:
                    job["status"] = "done"
                    job["progress"] = 1.0
                    job["message"] = f"Extracted {result.total_files:,} files."
                    job["session_id"] = result.session_id
                    job["total_files"] = result.total_files
                    job["skipped_count"] = len(result.skipped)

        thread = threading.Thread(
            target=_worker,
            daemon=True,
            name=f"tsf-extract-{job_id[:8]}",
        )
        thread.start()

        return jsonify({"success": True, "job_id": job_id, "filename": raw_name}), 202

    @app.route("/api/tsf/progress/<job_id>", methods=["GET"])
    def tsf_progress(job_id: str):
        from fwmigrate.tsf.extractor import is_valid_session_id

        if not is_valid_session_id(job_id):
            return jsonify({"success": False, "error": "Invalid TSF job ID."}), 400
        with jobs_lock:
            job = jobs.get(job_id)
            snapshot = dict(job) if job is not None else None
        if snapshot is None:
            return jsonify({"success": False, "error": "TSF job not found."}), 404
        return jsonify({"success": True, **snapshot})

    @app.route("/api/tsf/status", methods=["GET"])
    def tsf_status():
        session_id = request.args.get("session_id", "")
        idx, err = _require_tsf_index(session_id)
        if err is not None:
            return err
        assert idx is not None
        return jsonify({
            "success": True,
            "total_files": len(idx.file_index),
            "content_ready": idx.content_ready,
            "content_progress": idx.content_progress,
            "content_error": idx.content_error,
        })

    @app.route("/api/tsf/files", methods=["GET"])
    def tsf_files():
        session_id = request.args.get("session_id", "")
        idx, err = _require_tsf_index(session_id)
        if err is not None:
            return err
        assert idx is not None
        paths = sorted(idx.file_index.keys())[:5000]
        return jsonify({"success": True, "files": paths, "total": len(idx.file_index)})

    @app.route("/api/tsf/tree", methods=["GET"])
    def tsf_tree():
        from fwmigrate.tsf.file_preview import human_size
        from fwmigrate.tsf.indexer import list_dir

        session_id = request.args.get("session_id", "")
        idx, err = _require_tsf_index(session_id)
        if err is not None:
            return err
        assert idx is not None
        rel_path = request.args.get("path", "")
        dirs, files = list_dir(idx, rel_path)
        return jsonify({
            "success": True,
            "path": rel_path,
            "dirs": dirs,
            "files": [
                {
                    "rel_path": f.rel_path,
                    "name": f.name,
                    "size_bytes": f.size_bytes,
                    "size_human": human_size(f.size_bytes),
                    "is_text": f.is_text,
                }
                for f in files
            ],
        })

    @app.route("/api/tsf/file", methods=["GET"])
    def tsf_file():
        from fwmigrate.tsf.file_preview import human_size, page_containing_line, preview_file, read_page

        session_id = request.args.get("session_id", "")
        idx, err = _require_tsf_index(session_id)
        if err is not None:
            return err
        assert idx is not None

        rel_path = request.args.get("path", "")
        entry = idx.file_index.get(rel_path)
        if entry is None:
            return jsonify({"success": False, "error": "File not found in TSF archive."}), 404

        try:
            page = max(0, int(request.args.get("page", "0")))
            jump_line = max(0, int(request.args.get("jump_line", "0")))
        except ValueError:
            return jsonify({"success": False, "error": "Invalid page or line number."}), 400

        res = preview_file(entry.abs_path)
        if not res.success:
            return jsonify({
                "success": False,
                "rel_path": entry.rel_path,
                "is_binary": res.is_binary,
                "error": res.error,
                "size_human": human_size(entry.size_bytes),
            })

        target_page = page_containing_line(res, jump_line) if jump_line > 0 else page
        target_page = max(0, min(target_page, max(0, res.total_pages - 1)))
        lines = read_page(res, target_page)

        return jsonify({
            "success": True,
            "rel_path": entry.rel_path,
            "size_human": human_size(res.file_size_bytes),
            "truncated": res.truncated,
            "total_lines": res.total_lines,
            "total_pages": res.total_pages,
            "page": target_page,
            "lines": [[ln, txt] for ln, txt in lines],
        })

    @app.route("/api/tsf/file/search", methods=["GET"])
    def tsf_file_search():
        from fwmigrate.tsf.file_preview import preview_file, search_in_file

        session_id = request.args.get("session_id", "")
        idx, err = _require_tsf_index(session_id)
        if err is not None:
            return err
        assert idx is not None

        rel_path = request.args.get("path", "")
        entry = idx.file_index.get(rel_path)
        if entry is None:
            return jsonify({"success": False, "error": "File not found in TSF archive."}), 404

        q = request.args.get("q", "").strip()
        if not q:
            return jsonify({"success": True, "rel_path": rel_path, "matches": []})

        try:
            max_matches = max(1, min(500, int(request.args.get("max_matches", "200"))))
        except ValueError:
            return jsonify({"success": False, "error": "Invalid max_matches value."}), 400

        res = preview_file(entry.abs_path)
        if not res.success:
            return jsonify({"success": False, "error": res.error or "File cannot be searched."}), 400

        hits = search_in_file(res, q, max_matches=max_matches)
        return jsonify({
            "success": True,
            "rel_path": rel_path,
            "matches": [{"line_number": ln, "line_text": txt} for ln, txt in hits],
        })

    @app.route("/api/tsf/search", methods=["GET"])
    def tsf_search():
        from fwmigrate.tsf.file_preview import human_size
        from fwmigrate.tsf.indexer import search_content
        from fwmigrate.tsf.search import search_by_filename

        session_id = request.args.get("session_id", "")
        idx, err = _require_tsf_index(session_id)
        if err is not None:
            return err
        assert idx is not None

        mode = request.args.get("mode", "filename").strip().lower()
        query = request.args.get("q", "").strip()
        if not query:
            return jsonify({"success": True, "mode": mode, "results": []})

        if mode == "content":
            matches = search_content(idx, query, max_results=_SEARCH_LIMIT)
            return jsonify({
                "success": True,
                "mode": "content",
                "results": [
                    {
                        "rel_path": m.rel_path,
                        "line_number": m.line_number,
                        "line_text": m.line_text,
                    }
                    for m in matches
                ],
            })

        files = search_by_filename(idx, query)[:_SEARCH_LIMIT]
        return jsonify({
            "success": True,
            "mode": "filename",
            "results": [
                {
                    "rel_path": f.rel_path,
                    "name": f.name,
                    "size_human": human_size(f.size_bytes),
                }
                for f in files
            ],
        })

    @app.route("/api/tsf/download", methods=["GET"])
    def tsf_download():
        session_id = request.args.get("session_id", "")
        idx, err = _require_tsf_index(session_id)
        if err is not None:
            return err
        assert idx is not None

        rel_path = request.args.get("path", "")
        entry = idx.file_index.get(rel_path)
        if entry is None:
            return jsonify({"success": False, "error": "File not found."}), 404

        try:
            resolved = entry.abs_path.resolve()
            resolved.relative_to(idx.session_root.resolve())
        except (OSError, ValueError):
            return jsonify({"success": False, "error": "File path is outside session root."}), 403

        if not resolved.is_file():
            return jsonify({"success": False, "error": "File not found."}), 404

        return send_file(
            resolved,
            as_attachment=True,
            download_name=entry.name,
            mimetype="application/octet-stream",
        )

    @app.route("/api/tsf/session/<session_id>", methods=["DELETE"])
    def tsf_delete_session(session_id: str):
        import shutil
        from fwmigrate.tsf.extractor import cleanup_session, is_valid_session_id
        from fwmigrate.tsf.indexer import drop_index

        if not is_valid_session_id(session_id):
            return jsonify({"success": False, "error": "Invalid TSF session ID."}), 400
        drop_index(session_id)
        cleanup_session(session_id, sessions_root=_sessions_root(app))
        # Fallback: remove directly if sessions_root came from os.environ
        session_dir = _resolve_session_dir(session_id)
        if session_dir is not None and session_dir.exists():
            shutil.rmtree(session_dir, ignore_errors=True)
        with jobs_lock:
            active_sessions.discard(session_id)
            stale_keys = [k for k, v in log_scans.items() if v.get("session_id") == session_id]
            for k in stale_keys:
                log_scans.pop(k, None)
        return jsonify({"success": True})

    @app.route("/api/tsf/smart-search", methods=["POST"])
    def tsf_smart_search():
        from fwmigrate.tsf.smart_search import search as smart_search_run

        payload = request.get_json(silent=True, cache=False) or {}
        session_id = str(payload.get("session_id") or "")
        idx, err = _require_tsf_index(session_id)
        if err is not None:
            return err
        assert idx is not None

        query = str(payload.get("query") or "").strip()
        if not query:
            return jsonify({"success": False, "error": "Enter a keyword or phrase."}), 400

        mode = str(payload.get("mode") or "Any keyword")
        if mode not in {"Any keyword", "All keywords", "Exact phrase"}:
            mode = "Any keyword"
        scope = str(payload.get("scope") or "All files")
        if scope not in {"All files", "Filename and path"}:
            scope = "All files"
        path_filter = str(payload.get("path_filter") or "")
        try:
            context = max(0, min(20, int(payload.get("context", 5))))
        except (TypeError, ValueError):
            context = 5

        rows, stats = smart_search_run(idx, query, mode=mode, scope=scope, path_filter=path_filter, context=context)
        return jsonify({"success": True, "query": query, "matches": rows, "stats": stats})

    @app.route("/api/tsf/health", methods=["GET"])
    def tsf_health():
        from fwmigrate.source_reporting.lifecycle import build_paloalto_lifecycle_card, evaluate_paloalto_lifecycle
        from fwmigrate.tsf.health import analyze as analyze_health

        session_id = request.args.get("session_id", "")
        idx, err = _require_tsf_index(session_id)
        if err is not None:
            return err
        assert idx is not None

        rows, scanned, skipped = analyze_health(idx)
        lifecycle = None
        panos_row = next(
            (r for r in rows if r.get("Metric") == "PAN-OS version" and r.get("Value") not in ("", "Unknown")),
            None,
        )
        if panos_row is not None:
            eval_res = evaluate_paloalto_lifecycle(
                panos_row["Value"],
                is_exact_version=True,
                cache_only=True,
            )
            lifecycle = build_paloalto_lifecycle_card(eval_res)

        return jsonify({
            "success": True,
            "rows": rows,
            "scanned": scanned,
            "skipped": skipped,
            "lifecycle": lifecycle,
        })

    @app.route("/api/tsf/health/export", methods=["POST"])
    @limit_export_response
    def tsf_health_export():
        from fwmigrate.tsf.health import analyze as analyze_health
        from fwmigrate.tsf.health_exports import excel_report, pdf_report, word_report

        payload = request.get_json(silent=True, cache=False) or {}
        session_id = str(payload.get("session_id") or "")
        idx, err = _require_tsf_index(session_id)
        if err is not None:
            return err
        assert idx is not None

        fmt = str(payload.get("format") or "excel").strip().lower()
        customer = str(payload.get("customer") or "")[:200]
        rows, scanned, skipped = analyze_health(idx)

        exporters = {
            "excel": (excel_report, "xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
            "word": (word_report, "docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
            "pdf": (pdf_report, "pdf", "application/pdf"),
        }
        if fmt not in exporters:
            return jsonify({"success": False, "error": "Unsupported export format."}), 400

        fn, ext, mime = exporters[fmt]
        data = fn(rows, scanned, skipped, customer)
        return send_file(
            io.BytesIO(data),
            as_attachment=True,
            download_name=f"health_report.{ext}",
            mimetype=mime,
        )

    @app.route("/api/tsf/events/search", methods=["POST"])
    def tsf_events_search():
        from fwmigrate.tsf.smart_search import search as smart_search_run

        payload = request.get_json(silent=True, cache=False) or {}
        session_id = str(payload.get("session_id") or "")
        idx, err = _require_tsf_index(session_id)
        if err is not None:
            return err
        assert idx is not None

        path_filter = str(payload.get("path_filter") if payload.get("path_filter") is not None else "show_log_system")
        query = str(payload.get("query") if payload.get("query") is not None else "critical,error,warning,failed").strip()
        if not query:
            return jsonify({"success": False, "error": "Enter event keywords."}), 400

        rows, stats = smart_search_run(idx, query, path_filter=path_filter, context=5)
        events: list[dict[str, Any]] = []
        hourly: Counter[str] = Counter()
        level_set: set[str] = set()
        for row in rows:
            text = row["Text"]
            m = _EVENT_TS_RE.search(text)
            stamp = ""
            if m:
                try:
                    stamp = datetime.fromisoformat(m.group(0).replace("/", "-")).isoformat(sep=" ")
                except ValueError:
                    stamp = ""
            lvl_m = _EVENT_LVL_RE.search(text)
            level_hint = lvl_m.group(0).lower() if lvl_m else "unknown"
            level_set.add(level_hint)
            if stamp:
                hourly[stamp[:13]] += 1
            events.append({**row, "Timestamp": stamp, "Level hint": level_hint})

        events.sort(key=lambda r: (not bool(r["Timestamp"]), r["Timestamp"]))
        return jsonify({
            "success": True,
            "events": events,
            "stats": stats,
            "levels": sorted(level_set),
            "hourly_counts": [{"hour": h, "count": hourly[h]} for h in sorted(hourly)],
        })

    def _filter_log_rows(
        rows: list[dict],
        *,
        categories: set[str] | None,
        levels: set[str] | None,
        query: str,
    ) -> list[dict]:
        q_fold = query.casefold().strip()
        return [
            r
            for r in rows
            if (categories is None or r["Category"] in categories)
            and (levels is None or r["Level"] in levels)
            and (not q_fold or q_fold in r["Text"].casefold())
        ]

    def _build_log_analysis_payload(scan_id: str, rows: list[dict], limited: bool, session_id: str = "") -> dict[str, Any]:
        from fwmigrate.tsf.connection_view import conversations
        from fwmigrate.tsf.diagnostic_findings import findings
        from fwmigrate.tsf.log_groups import summarize, trace_groups
        from fwmigrate.tsf.log_review_summary import capture_summary, review_checks, tunnel_summary
        from fwmigrate.tsf.readable_logs import vpn_sessions
        from fwmigrate.tsf.vpn_stages import stages

        categories = sorted({r["Category"] for r in rows})
        levels = sorted({r["Level"] for r in rows})
        cat_counts = Counter(r["Category"] for r in rows)
        ordered_timeline = sorted(rows, key=lambda r: (not bool(r["Timestamp"]), r["Timestamp"], r["Line"]))
        conv_groups = [
            {**g, "Events": g["Events"][:100]}
            for g in conversations(rows)
        ]

        return {
            "success": True,
            "scan_id": scan_id,
            "session_id": session_id,
            "total_rows": len(rows),
            "limited": limited,
            "source_files": sorted({r["File"] for r in rows}),
            "categories": categories,
            "levels": levels,
            "category_counts": [{"category": k, "count": v} for k, v in cat_counts.most_common()],
            "vpn_sessions": vpn_sessions(rows),
            "findings": findings(rows)[:2000],
            "grouped_observations": summarize(rows),
            "trace_groups": trace_groups(rows),
            "vpn_stages": stages(rows)[:2000],
            "capture_summary": capture_summary(rows),
            "tunnel_summary": tunnel_summary(rows),
            "review_checks": review_checks(rows),
            "conversations": conv_groups,
            "timeline_preview": ordered_timeline[:250],
            "raw_preview": [{"File": r["File"], "Line": r["Line"], "Event": r["Event"], "Text": r["Text"]} for r in rows[:100]],
        }

    @app.route("/api/tsf/logs/analyze", methods=["POST"])
    def tsf_logs_analyze():
        from fwmigrate.tsf.log_bundle import bundle
        from fwmigrate.tsf.readable_logs import scan as scan_log

        uploaded = request.files.get("file")
        session_id = ""
        if uploaded and uploaded.filename:
            raw_name = Path(uploaded.filename).name
            lowered = raw_name.lower()
            if not any(lowered.endswith(ext) for ext in _SUPPORTED_LOG_EXTENSIONS):
                return jsonify({"success": False, "error": "Unsupported diagnostic file type."}), 400
            max_mb = int(app.config.get("MAX_UPLOAD_MB", 500 if app.config.get("WEB_MODE") == "local" else 50))
            max_bytes = max_mb * 1024 * 1024
            raw_bytes = uploaded.stream.read(max_bytes + 1)
            if len(raw_bytes) > max_bytes:
                return jsonify({"success": False, "error": f"Diagnostic file exceeds {max_mb} MB limit."}), 413
            stream = io.BytesIO(raw_bytes)
            if lowered.endswith((".zip", ".tar", ".tgz", ".tar.gz")):
                rows, limited = bundle(stream, raw_name)
            else:
                rows, limited = scan_log(stream, raw_name)
            session_id = str(request.form.get("session_id") or "")
        else:
            payload = request.get_json(silent=True, cache=False) or {}
            session_id = str(payload.get("session_id") or "")
            rel_path = str(payload.get("rel_path") or "")
            idx, err = _require_tsf_index(session_id)
            if err is not None:
                return err
            assert idx is not None
            entry = idx.file_index.get(rel_path)
            if entry is None:
                return jsonify({"success": False, "error": "Selected TSF file not found."}), 404
            resolved = entry.abs_path.resolve()
            try:
                resolved.relative_to(idx.session_root.resolve())
            except ValueError:
                return jsonify({"success": False, "error": "File path is outside session root."}), 403
            with resolved.open("rb") as fh:
                rows, limited = scan_log(fh, rel_path)

        scan_id = uuid.uuid4().hex
        with jobs_lock:
            log_scans[scan_id] = {
                "session_id": session_id,
                "rows": rows,
                "limited": limited,
            }
            while len(log_scans) > _MAX_LOG_SCANS:
                log_scans.popitem(last=False)

        return jsonify(_build_log_analysis_payload(scan_id, rows, limited, session_id=session_id))

    @app.route("/api/tsf/logs/rows", methods=["GET"])
    def tsf_logs_rows():
        from fwmigrate.tsf.connection_view import conversations
        from fwmigrate.tsf.diagnostic_findings import findings
        from fwmigrate.tsf.log_groups import summarize, trace_groups
        from fwmigrate.tsf.log_review_summary import capture_summary, review_checks, tunnel_summary
        from fwmigrate.tsf.vpn_stages import stages

        scan_id = request.args.get("scan_id", "")
        with jobs_lock:
            entry = log_scans.get(scan_id)
            if entry is not None:
                log_scans.move_to_end(scan_id)
        if entry is None:
            return jsonify({"success": False, "error": "Diagnostic log scan expired or not found."}), 404

        rows = entry["rows"]
        cats_param = request.args.get("categories")
        lvls_param = request.args.get("levels")
        categories = set(cats_param.split(",")) if cats_param is not None and cats_param != "" else (set() if cats_param == "" else None)
        levels = set(lvls_param.split(",")) if lvls_param is not None and lvls_param != "" else (set() if lvls_param == "" else None)
        query = request.args.get("q", "")

        filtered = _filter_log_rows(rows, categories=categories, levels=levels, query=query)
        view = request.args.get("view", "timeline").strip().lower()
        try:
            page = max(1, int(request.args.get("page", "1")))
            page_size = max(1, min(500, int(request.args.get("page_size", "250" if view == "timeline" else "100"))))
        except ValueError:
            return jsonify({"success": False, "error": "Invalid pagination parameter."}), 400

        if view == "raw":
            total_pages = max(1, (len(filtered) + page_size - 1) // page_size)
            page = min(page, total_pages)
            start = (page - 1) * page_size
            items = [
                {"File": r["File"], "Line": r["Line"], "Event": r["Event"], "Text": r["Text"]}
                for r in filtered[start : start + page_size]
            ]
        else:
            ordered = sorted(filtered, key=lambda r: (not bool(r["Timestamp"]), r["Timestamp"], r["Line"]))
            total_pages = max(1, (len(ordered) + page_size - 1) // page_size)
            page = min(page, total_pages)
            start = (page - 1) * page_size
            items = ordered[start : start + page_size]

        cat_counts = Counter(r["Category"] for r in filtered)
        return jsonify({
            "success": True,
            "total_filtered": len(filtered),
            "page": page,
            "total_pages": total_pages,
            "rows": items,
            "category_counts": [{"category": k, "count": v} for k, v in cat_counts.most_common()],
            "findings": findings(filtered)[:2000],
            "grouped_observations": summarize(filtered),
            "trace_groups": trace_groups(filtered),
            "vpn_stages": stages(filtered)[:2000],
            "capture_summary": capture_summary(filtered),
            "tunnel_summary": tunnel_summary(filtered),
            "review_checks": review_checks(filtered),
            "conversations": [{**g, "Events": g["Events"][:100]} for g in conversations(filtered)],
        })

    @app.route("/api/tsf/logs/export", methods=["POST"])
    @limit_export_response
    def tsf_logs_export():
        from fwmigrate.tsf.diagnostic_findings import findings
        from fwmigrate.tsf.health_exports import excel_report, pdf_report, word_report

        payload = request.get_json(silent=True, cache=False) or {}
        scan_id = str(payload.get("scan_id") or "")
        with jobs_lock:
            entry = log_scans.get(scan_id)
        if entry is None:
            return jsonify({"success": False, "error": "Diagnostic log scan expired or not found."}), 404

        rows = entry["rows"]
        cats = set(payload["categories"]) if isinstance(payload.get("categories"), list) else None
        lvls = set(payload["levels"]) if isinstance(payload.get("levels"), list) else None
        query = str(payload.get("query") or "")
        filtered = _filter_log_rows(rows, categories=cats, levels=lvls, query=query)

        report_rows = [
            {
                "Metric": o["Observation"],
                "Value": o["Timestamp"],
                "Status": "Observation",
                "Source": o["File"],
                "Line": o["Line"],
                "Command": o["Category"],
                "Evidence": o["Evidence"],
            }
            for o in findings(filtered)[:1000]
        ]

        fmt = str(payload.get("format") or "excel").strip().lower()
        customer = str(payload.get("customer") or "")[:200]
        exporters = {
            "excel": (excel_report, "xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
            "word": (word_report, "docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
            "pdf": (pdf_report, "pdf", "application/pdf"),
        }
        if fmt not in exporters:
            return jsonify({"success": False, "error": "Unsupported export format."}), 400

        fn, ext, mime = exporters[fmt]
        data = fn(
            report_rows,
            len({r["File"] for r in rows}),
            0,
            f"{customer} | Diagnostic observations (maximum 1000; partial input possible)".strip(" |"),
            title="Firewall Diagnostic Log Report",
        )
        return send_file(
            io.BytesIO(data),
            as_attachment=True,
            download_name=f"diagnostic_report.{ext}",
            mimetype=mime,
        )
