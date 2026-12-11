"""Application operations over extracted Palo Alto TSF sessions."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from collections import Counter
from collections import OrderedDict
from datetime import datetime
from io import BytesIO
from pathlib import Path
import re
import threading
import uuid


class TsfApplicationError(ValueError):
    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.status = status


class TsfApplicationService:
    """Read and search TSF sessions without HTTP request or Flask state."""

    def __init__(self, *, sessions_root: Path | None = None, max_zip_mb: int = 500, ttl_hours: float = 6) -> None:
        from fwmigrate.tsf.extractor import DEFAULT_SESSIONS_ROOT

        self.sessions_root = Path(sessions_root) if sessions_root is not None else DEFAULT_SESSIONS_ROOT
        self.max_zip_mb = max(1, int(max_zip_mb))
        self.ttl_hours = max(0.1, float(ttl_hours))
        self.jobs: dict[str, dict] = {}
        self.jobs_lock = threading.Lock()
        self.active_sessions: set[str] = set()
        self.log_scans: OrderedDict[str, dict] = OrderedDict()
        self._slots = threading.BoundedSemaphore(2)
        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="fwmigrate-tsf")
        self._closed = False

    @staticmethod
    def _filter_log_rows(rows: list[dict], *, categories: set[str] | None, levels: set[str] | None, query: str):
        folded = query.casefold().strip()
        return [
            row for row in rows
            if (categories is None or row["Category"] in categories)
            and (levels is None or row["Level"] in levels)
            and (not folded or folded in row["Text"].casefold())
        ]

    def _log_analysis_payload(self, scan_id: str, rows: list[dict], limited: bool, session_id: str = "") -> dict:
        from fwmigrate.tsf.connection_view import conversations
        from fwmigrate.tsf.diagnostic_findings import findings
        from fwmigrate.tsf.log_groups import summarize, trace_groups
        from fwmigrate.tsf.log_review_summary import capture_summary, review_checks, tunnel_summary
        from fwmigrate.tsf.readable_logs import vpn_sessions
        from fwmigrate.tsf.vpn_stages import stages

        categories = sorted({row["Category"] for row in rows})
        levels = sorted({row["Level"] for row in rows})
        category_counts = Counter(row["Category"] for row in rows)
        timeline = sorted(rows, key=lambda row: (not bool(row["Timestamp"]), row["Timestamp"], row["Line"]))
        return {
            "success": True,
            "scan_id": scan_id,
            "session_id": session_id,
            "total_rows": len(rows),
            "limited": limited,
            "source_files": sorted({row["File"] for row in rows}),
            "categories": categories,
            "levels": levels,
            "category_counts": [{"category": key, "count": value} for key, value in category_counts.most_common()],
            "vpn_sessions": vpn_sessions(rows),
            "findings": findings(rows)[:2000],
            "grouped_observations": summarize(rows),
            "trace_groups": trace_groups(rows),
            "vpn_stages": stages(rows)[:2000],
            "capture_summary": capture_summary(rows),
            "tunnel_summary": tunnel_summary(rows),
            "review_checks": review_checks(rows),
            "conversations": [{**group, "Events": group["Events"][:100]} for group in conversations(rows)],
            "timeline_preview": timeline[:250],
            "raw_preview": [
                {"File": row["File"], "Line": row["Line"], "Event": row["Event"], "Text": row["Text"]}
                for row in rows[:100]
            ],
        }

    def submit_archive(self, source_path: Path, filename: str, *, delete_source: bool = False) -> dict:
        from fwmigrate.tsf.extractor import cleanup_old_sessions

        name = Path(filename or "").name
        suffix = next((ext for ext in (".tar.gz", ".tgz", ".zip") if name.lower().endswith(ext)), None)
        if suffix is None:
            raise TsfApplicationError("Upload must be a .zip, .tgz, or .tar.gz TSF archive.")
        try:
            path = Path(source_path).resolve(strict=True)
        except OSError:
            raise TsfApplicationError("Cannot read uploaded archive.") from None
        try:
            size = path.stat().st_size
        except OSError:
            raise TsfApplicationError("Cannot read uploaded archive.") from None
        if size <= 0:
            raise TsfApplicationError("The uploaded archive is empty.")
        if size > self.max_zip_mb * 1024 * 1024:
            raise TsfApplicationError(f"TSF archive exceeds the {self.max_zip_mb} MB upload limit.", 413)
        if not self._slots.acquire(blocking=False):
            raise TsfApplicationError("TSF extraction queue is full; retry shortly.", 429)
        if self._closed:
            self._slots.release()
            raise TsfApplicationError("TSF service is shutting down.", 503)

        cleanup_old_sessions(max_age_hours=self.ttl_hours, sessions_root=self.sessions_root)
        self.sessions_root.mkdir(parents=True, exist_ok=True)
        job_id = uuid.uuid4().hex
        with self.jobs_lock:
            self._prune_jobs_locked()
            self.jobs[job_id] = {
                "status": "running", "progress": 0.0, "message": "Queued for extraction…",
                "filename": name, "session_id": "", "total_files": 0, "skipped_count": 0, "error": "",
            }
        try:
            self._executor.submit(self._extract, job_id, path, delete_source)
        except RuntimeError:
            self._slots.release()
            with self.jobs_lock:
                self.jobs.pop(job_id, None)
            raise TsfApplicationError("TSF service is shutting down.", 503) from None
        return {"success": True, "job_id": job_id, "filename": name}

    def _prune_jobs_locked(self) -> None:
        if len(self.jobs) <= 64:
            return
        finished = [job_id for job_id, row in self.jobs.items() if row.get("status") != "running"]
        for job_id in finished[: max(0, len(self.jobs) - 64)]:
            self.jobs.pop(job_id, None)

    def _update_job(self, job_id: str, **values) -> None:
        with self.jobs_lock:
            job = self.jobs.get(job_id)
            if job is not None:
                job.update(values)

    def _extract(self, job_id: str, source_path: Path, delete_source: bool) -> None:
        from fwmigrate.tsf.extractor import cleanup_session, validate_and_extract
        from fwmigrate.tsf.indexer import build_file_index, drop_index, start_content_indexing

        def on_progress(frac: float, message: str) -> None:
            self._update_job(job_id, progress=max(0.0, min(0.92, frac * 0.92)), message=message)

        try:
            result = validate_and_extract(
                source_path,
                progress_cb=on_progress,
                max_zip_mb=self.max_zip_mb,
                sessions_root=self.sessions_root,
            )
            if not result.success or result.session_path is None:
                self._update_job(job_id, status="error", progress=1.0, error=result.error or "TSF extraction failed.")
                return
            self._update_job(job_id, progress=0.95, message="Building file directory index…")
            try:
                build_file_index(result.session_id, result.session_path)
                start_content_indexing(result.session_id)
            except Exception as exc:
                drop_index(result.session_id)
                cleanup_session(result.session_id, sessions_root=self.sessions_root)
                self._update_job(job_id, status="error", progress=1.0,
                                 error=str(exc) or "Failed to index TSF archive.")
                return
            with self.jobs_lock:
                self.active_sessions.add(result.session_id)
                job = self.jobs.get(job_id)
                if job is not None:
                    job.update({
                        "status": "done", "progress": 1.0,
                        "message": f"Extracted {result.total_files:,} files.",
                        "session_id": result.session_id, "total_files": result.total_files,
                        "skipped_count": len(result.skipped),
                    })
        except Exception as exc:
            self._update_job(job_id, status="error", progress=1.0, error=str(exc) or "TSF extraction failed.")
        finally:
            self._slots.release()
            if delete_source:
                source_path.unlink(missing_ok=True)

    def progress(self, job_id: str) -> dict:
        from fwmigrate.tsf.extractor import is_valid_session_id

        if not is_valid_session_id(job_id):
            raise TsfApplicationError("Invalid TSF job ID.", 400)
        with self.jobs_lock:
            job = self.jobs.get(job_id)
            snapshot = dict(job) if job is not None else None
        if snapshot is None:
            raise TsfApplicationError("TSF job not found.", 404)
        return {"success": True, **snapshot}

    def delete_session(self, session_id: str) -> dict:
        import shutil
        from fwmigrate.tsf.extractor import cleanup_session, is_valid_session_id
        from fwmigrate.tsf.indexer import drop_index

        if not is_valid_session_id(session_id):
            raise TsfApplicationError("Invalid TSF session ID.", 400)
        drop_index(session_id)
        cleanup_session(session_id, sessions_root=self.sessions_root)
        session_path = (self.sessions_root / session_id).resolve()
        try:
            session_path.relative_to(self.sessions_root.resolve())
        except ValueError:
            raise TsfApplicationError("Invalid TSF session path.", 403) from None
        if session_path.is_dir():
            shutil.rmtree(session_path, ignore_errors=True)
        with self.jobs_lock:
            self.active_sessions.discard(session_id)
            for key in [key for key, value in self.log_scans.items() if value.get("session_id") == session_id]:
                self.log_scans.pop(key, None)
        return {"success": True}

    def reset(self) -> dict:
        with self.jobs_lock:
            session_ids = list(self.active_sessions)
            self.active_sessions.clear()
            self.jobs.clear()
            self.log_scans.clear()
        from fwmigrate.tsf.extractor import cleanup_session
        from fwmigrate.tsf.indexer import drop_index

        for session_id in session_ids:
            drop_index(session_id)
            cleanup_session(session_id, sessions_root=self.sessions_root)
        return {"success": True}

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._executor.shutdown(wait=True, cancel_futures=True)
        from fwmigrate.tsf.extractor import cleanup_session
        from fwmigrate.tsf.indexer import drop_index

        with self.jobs_lock:
            session_ids = list(self.active_sessions)
            self.active_sessions.clear()
            self.log_scans.clear()
        for session_id in session_ids:
            drop_index(session_id)
            cleanup_session(session_id, sessions_root=self.sessions_root)

    def _index(self, session_id: str):
        from fwmigrate.tsf.extractor import is_valid_session_id
        from fwmigrate.tsf.indexer import get_index

        if not isinstance(session_id, str) or not is_valid_session_id(session_id):
            raise TsfApplicationError("Invalid TSF session ID.", 400)
        index = get_index(session_id)
        if index is None:
            raise TsfApplicationError("TSF session expired or not found.", 404)
        return index

    def status(self, session_id: str) -> dict:
        index = self._index(session_id)
        return {
            "success": True,
            "total_files": len(index.file_index),
            "content_ready": index.content_ready,
            "content_progress": index.content_progress,
            "content_error": index.content_error,
        }

    def files(self, session_id: str) -> dict:
        index = self._index(session_id)
        paths = sorted(index.file_index.keys())[:5000]
        return {"success": True, "files": paths, "total": len(index.file_index)}

    def tree(self, session_id: str, path: str = "") -> dict:
        from fwmigrate.tsf.file_preview import human_size
        from fwmigrate.tsf.indexer import list_dir

        index = self._index(session_id)
        dirs, files = list_dir(index, path)
        return {
            "success": True,
            "path": path,
            "dirs": dirs,
            "files": [
                {
                    "rel_path": entry.rel_path,
                    "name": entry.name,
                    "size_bytes": entry.size_bytes,
                    "size_human": human_size(entry.size_bytes),
                    "is_text": entry.is_text,
                }
                for entry in files
            ],
        }

    def preview_file(self, session_id: str, path: str, page: int = 0, jump_line: int = 0) -> dict:
        from fwmigrate.tsf.file_preview import human_size, page_containing_line, preview_file, read_page

        index = self._index(session_id)
        entry = index.file_index.get(path)
        if entry is None:
            raise TsfApplicationError("File not found in TSF archive.", 404)
        try:
            page = max(0, int(page))
            jump_line = max(0, int(jump_line))
        except (TypeError, ValueError):
            raise TsfApplicationError("Invalid page or line number.", 400) from None

        result = preview_file(entry.abs_path)
        if not result.success:
            return {
                "success": False,
                "rel_path": entry.rel_path,
                "is_binary": result.is_binary,
                "error": result.error,
                "size_human": human_size(entry.size_bytes),
            }
        target_page = page_containing_line(result, jump_line) if jump_line > 0 else page
        target_page = max(0, min(target_page, max(0, result.total_pages - 1)))
        lines = read_page(result, target_page)
        return {
            "success": True,
            "rel_path": entry.rel_path,
            "size_human": human_size(result.file_size_bytes),
            "truncated": result.truncated,
            "total_lines": result.total_lines,
            "total_pages": result.total_pages,
            "page": target_page,
            "lines": [[line_number, line_text] for line_number, line_text in lines],
        }

    def search_file(self, session_id: str, path: str, query: str, max_matches: int = 200) -> dict:
        from fwmigrate.tsf.file_preview import preview_file, search_in_file

        index = self._index(session_id)
        entry = index.file_index.get(path)
        if entry is None:
            raise TsfApplicationError("File not found in TSF archive.", 404)
        query = query.strip() if isinstance(query, str) else ""
        if not query:
            return {"success": True, "rel_path": path, "matches": []}
        try:
            limit = max(1, min(500, int(max_matches)))
        except (TypeError, ValueError):
            raise TsfApplicationError("Invalid max_matches value.", 400) from None
        result = preview_file(entry.abs_path)
        if not result.success:
            raise TsfApplicationError(result.error or "File cannot be searched.", 400)
        hits = search_in_file(result, query, max_matches=limit)
        return {
            "success": True,
            "rel_path": path,
            "matches": [{"line_number": number, "line_text": text} for number, text in hits],
        }

    def search(self, session_id: str, mode: str = "filename", query: str = "") -> dict:
        from fwmigrate.tsf.file_preview import human_size
        from fwmigrate.tsf.indexer import search_content
        from fwmigrate.tsf.search import search_by_filename

        index = self._index(session_id)
        mode = mode.strip().lower() if isinstance(mode, str) else "filename"
        query = query.strip() if isinstance(query, str) else ""
        if not query:
            return {"success": True, "mode": mode, "results": []}
        if mode == "content":
            matches = search_content(index, query, max_results=300)
            return {
                "success": True,
                "mode": "content",
                "results": [
                    {"rel_path": match.rel_path, "line_number": match.line_number, "line_text": match.line_text}
                    for match in matches
                ],
            }
        files = search_by_filename(index, query)[:300]
        return {
            "success": True,
            "mode": "filename",
            "results": [
                {"rel_path": entry.rel_path, "name": entry.name, "size_human": human_size(entry.size_bytes)}
                for entry in files
            ],
        }

    def smart_search(self, session_id: str, query: str, *, mode: str = "Any keyword", scope: str = "All files",
                     path_filter: str = "", context: int = 5) -> dict:
        from fwmigrate.tsf.smart_search import search

        index = self._index(session_id)
        query = query.strip() if isinstance(query, str) else ""
        if not query:
            raise TsfApplicationError("Enter a keyword or phrase.")
        if mode not in {"Any keyword", "All keywords", "Exact phrase"}:
            mode = "Any keyword"
        if scope not in {"All files", "Filename and path"}:
            scope = "All files"
        try:
            context = max(0, min(20, int(context)))
        except (TypeError, ValueError):
            context = 5
        rows, stats = search(index, query, mode=mode, scope=scope, path_filter=path_filter, context=context)
        return {"success": True, "query": query, "matches": rows, "stats": stats}

    def health(self, session_id: str) -> dict:
        from fwmigrate.source_reporting.lifecycle import build_paloalto_lifecycle_card, evaluate_paloalto_lifecycle
        from fwmigrate.tsf.health import analyze

        index = self._index(session_id)
        rows, scanned, skipped = analyze(index)
        lifecycle = None
        version_row = next(
            (row for row in rows if row.get("Metric") == "PAN-OS version" and row.get("Value") not in ("", "Unknown")),
            None,
        )
        if version_row is not None:
            result = evaluate_paloalto_lifecycle(version_row["Value"], is_exact_version=True, cache_only=True)
            lifecycle = build_paloalto_lifecycle_card(result)
        return {"success": True, "rows": rows, "scanned": scanned, "skipped": skipped, "lifecycle": lifecycle}

    def export_health(self, session_id: str, *, fmt: str = "excel", customer: str = "") -> tuple[bytes, str, str]:
        from fwmigrate.tsf.health import analyze
        from fwmigrate.tsf.health_exports import excel_report, pdf_report, word_report

        index = self._index(session_id)
        fmt = fmt.strip().lower() if isinstance(fmt, str) else "excel"
        customer = customer[:200] if isinstance(customer, str) else ""
        exporters = {
            "excel": (excel_report, "xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
            "word": (word_report, "docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
            "pdf": (pdf_report, "pdf", "application/pdf"),
        }
        if fmt not in exporters:
            raise TsfApplicationError("Unsupported export format.")
        rows, scanned, skipped = analyze(index)
        fn, ext, mime = exporters[fmt]
        return fn(rows, scanned, skipped, customer), f"health_report.{ext}", mime

    def events_search(self, session_id: str, *, path_filter: str = "show_log_system",
                      query: str = "critical,error,warning,failed") -> dict:
        from fwmigrate.tsf.smart_search import search

        index = self._index(session_id)
        query = query.strip() if isinstance(query, str) else ""
        if not query:
            raise TsfApplicationError("Enter event keywords.")
        rows, stats = search(index, query, path_filter=path_filter, context=5)
        events: list[dict] = []
        hourly: Counter[str] = Counter()
        levels: set[str] = set()
        timestamp_re = re.compile(r"\b\d{4}[-/]\d{2}[-/]\d{2}[ T]\d{2}:\d{2}:\d{2}\b")
        level_re = re.compile(r"\b(critical|error|warning|warn|info|debug)\b", re.I)
        for row in rows:
            text = row["Text"]
            match = timestamp_re.search(text)
            stamp = ""
            if match:
                try:
                    stamp = datetime.fromisoformat(match.group(0).replace("/", "-")).isoformat(sep=" ")
                except ValueError:
                    pass
            level_match = level_re.search(text)
            level_hint = level_match.group(0).lower() if level_match else "unknown"
            levels.add(level_hint)
            if stamp:
                hourly[stamp[:13]] += 1
            events.append({**row, "Timestamp": stamp, "Level hint": level_hint})
        events.sort(key=lambda row: (not bool(row["Timestamp"]), row["Timestamp"]))
        return {
            "success": True,
            "events": events,
            "stats": stats,
            "levels": sorted(levels),
            "hourly_counts": [{"hour": hour, "count": hourly[hour]} for hour in sorted(hourly)],
        }

    def analyze_logs(self, *, session_id: str = "", rel_path: str = "", filename: str = "",
                     file_bytes: bytes | None = None, file_path: Path | None = None) -> dict:
        from fwmigrate.tsf.log_bundle import bundle
        from fwmigrate.tsf.readable_logs import scan

        if file_bytes is not None or file_path is not None:
            name = Path(filename or (file_path.name if file_path else "diagnostic.log")).name
            lowered = name.lower()
            allowed = (".txt", ".log", ".csv", ".out", ".zip", ".tar", ".tgz", ".gz")
            if not any(lowered.endswith(ext) for ext in allowed):
                raise TsfApplicationError("Unsupported diagnostic file type.")
            stream_ctx = BytesIO(file_bytes) if file_bytes is not None else Path(file_path).open("rb")
            with stream_ctx as stream:
                if lowered.endswith((".zip", ".tar", ".tgz", ".tar.gz")):
                    rows, limited = bundle(stream, name)
                else:
                    rows, limited = scan(stream, name)
        else:
            index = self._index(session_id)
            entry = index.file_index.get(rel_path)
            if entry is None:
                raise TsfApplicationError("Selected TSF file not found.", 404)
            try:
                path = entry.abs_path.resolve()
                path.relative_to(index.session_root.resolve())
            except (OSError, ValueError):
                raise TsfApplicationError("File path is outside session root.", 403) from None
            with path.open("rb") as stream:
                rows, limited = scan(stream, rel_path)
        scan_id = uuid.uuid4().hex
        with self.jobs_lock:
            self.log_scans[scan_id] = {"session_id": session_id, "rows": rows, "limited": limited}
            while len(self.log_scans) > 16:
                self.log_scans.popitem(last=False)
        return self._log_analysis_payload(scan_id, rows, limited, session_id=session_id)

    def log_rows(self, scan_id: str, *, categories=None, levels=None, query: str = "", view: str = "timeline",
                 page: int = 1, page_size: int | None = None) -> dict:
        from fwmigrate.tsf.connection_view import conversations
        from fwmigrate.tsf.diagnostic_findings import findings
        from fwmigrate.tsf.log_groups import summarize, trace_groups
        from fwmigrate.tsf.log_review_summary import capture_summary, review_checks, tunnel_summary
        from fwmigrate.tsf.vpn_stages import stages

        with self.jobs_lock:
            entry = self.log_scans.get(scan_id)
            if entry is not None:
                self.log_scans.move_to_end(scan_id)
        if entry is None:
            raise TsfApplicationError("Diagnostic log scan expired or not found.", 404)
        if isinstance(categories, str):
            categories = set(categories.split(",")) if categories else set()
        if isinstance(levels, str):
            levels = set(levels.split(",")) if levels else set()
        filtered = self._filter_log_rows(entry["rows"], categories=categories, levels=levels, query=query)
        view = view.strip().lower() if isinstance(view, str) else "timeline"
        try:
            page = max(1, int(page))
            page_size = max(1, min(500, int(page_size if page_size is not None else (250 if view == "timeline" else 100))))
        except (TypeError, ValueError):
            raise TsfApplicationError("Invalid pagination parameter.") from None
        ordered = filtered if view == "raw" else sorted(
            filtered, key=lambda row: (not bool(row["Timestamp"]), row["Timestamp"], row["Line"])
        )
        total_pages = max(1, (len(ordered) + page_size - 1) // page_size)
        page = min(page, total_pages)
        start = (page - 1) * page_size
        if view == "raw":
            items = [
                {"File": row["File"], "Line": row["Line"], "Event": row["Event"], "Text": row["Text"]}
                for row in ordered[start:start + page_size]
            ]
        else:
            items = ordered[start:start + page_size]
        category_counts = Counter(row["Category"] for row in filtered)
        return {
            "success": True, "total_filtered": len(filtered), "page": page, "total_pages": total_pages,
            "rows": items,
            "category_counts": [{"category": key, "count": value} for key, value in category_counts.most_common()],
            "findings": findings(filtered)[:2000], "grouped_observations": summarize(filtered),
            "trace_groups": trace_groups(filtered), "vpn_stages": stages(filtered)[:2000],
            "capture_summary": capture_summary(filtered), "tunnel_summary": tunnel_summary(filtered),
            "review_checks": review_checks(filtered),
            "conversations": [{**group, "Events": group["Events"][:100]} for group in conversations(filtered)],
        }

    def export_logs(self, scan_id: str, *, categories=None, levels=None, query: str = "", fmt: str = "excel",
                    customer: str = "") -> tuple[bytes, str, str]:
        from fwmigrate.tsf.diagnostic_findings import findings
        from fwmigrate.tsf.health_exports import excel_report, pdf_report, word_report

        with self.jobs_lock:
            entry = self.log_scans.get(scan_id)
        if entry is None:
            raise TsfApplicationError("Diagnostic log scan expired or not found.", 404)
        filtered = self._filter_log_rows(entry["rows"], categories=categories, levels=levels, query=query)
        report_rows = [
            {
                "Metric": item["Observation"], "Value": item["Timestamp"], "Status": "Observation",
                "Source": item["File"], "Line": item["Line"], "Command": item["Category"],
                "Evidence": item["Evidence"],
            }
            for item in findings(filtered)[:1000]
        ]
        fmt = fmt.strip().lower() if isinstance(fmt, str) else "excel"
        customer = customer[:200] if isinstance(customer, str) else ""
        exporters = {
            "excel": (excel_report, "xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
            "word": (word_report, "docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
            "pdf": (pdf_report, "pdf", "application/pdf"),
        }
        if fmt not in exporters:
            raise TsfApplicationError("Unsupported export format.")
        fn, ext, mime = exporters[fmt]
        data = fn(
            report_rows, len({row["File"] for row in entry["rows"]}), 0,
            f"{customer} | Diagnostic observations (maximum 1000; partial input possible)".strip(" |"),
            title="Firewall Diagnostic Log Report",
        )
        return data, f"diagnostic_report.{ext}", mime

    def resolve_download_file(self, session_id: str, path: str) -> tuple[Path, str]:
        index = self._index(session_id)
        entry = index.file_index.get(path)
        if entry is None:
            raise TsfApplicationError("File not found.", 404)
        try:
            resolved = entry.abs_path.resolve()
            resolved.relative_to(index.session_root.resolve())
        except (OSError, ValueError):
            raise TsfApplicationError("File path is outside session root.", 403) from None
        if not resolved.is_file():
            raise TsfApplicationError("File not found.", 404)
        if not resolved.is_file():
            raise TsfApplicationError("File not found.", 404) from None
        return resolved, entry.name
