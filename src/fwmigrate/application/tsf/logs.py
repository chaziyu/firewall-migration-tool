"""Transport-independent TSF diagnostic log analysis and bounded scan store."""

from __future__ import annotations

from collections import Counter, OrderedDict
import io
from pathlib import Path
import threading
from typing import Any
import uuid

from fwmigrate.tsf.archive_storage import entry_path

from fwmigrate.application.errors import AccessDeniedError, NotFoundError, SourceLimitError, ValidationError
from fwmigrate.application.tsf.sessions import TsfSessionManager

MAX_LOG_SCANS = 16
SUPPORTED_LOG_EXTENSIONS: tuple[str, ...] = (".txt", ".log", ".csv", ".out", ".zip", ".tar", ".tgz", ".gz")


def filter_log_rows(
    rows: list[dict[str, Any]],
    *,
    categories: set[str] | None,
    levels: set[str] | None,
    query: str,
) -> list[dict[str, Any]]:
    q_fold = query.casefold().strip()
    return [
        r
        for r in rows
        if (categories is None or r["Category"] in categories)
        and (levels is None or r["Level"] in levels)
        and (not q_fold or q_fold in r["Text"].casefold())
    ]


def build_log_analysis_payload(
    scan_id: str,
    rows: list[dict[str, Any]],
    limited: bool,
    session_id: str = "",
) -> dict[str, Any]:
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
        "raw_preview": [
            {"File": r["File"], "Line": r["Line"], "Event": r["Event"], "Text": r["Text"],
             **({"EndLine": r["EndLine"]} if "EndLine" in r else {})}
            for r in rows[:100]
        ],
    }


class TsfLogService:
    """Coordinates diagnostic log scanning, bounded scan caching, and filtering."""

    def __init__(
        self,
        sessions: TsfSessionManager,
        *,
        lock: threading.Lock | None = None,
        max_log_scans: int = MAX_LOG_SCANS,
    ) -> None:
        self._sessions = sessions
        self.lock = lock or sessions.lock
        self._max_log_scans = max(1, int(max_log_scans))
        self.log_scans: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._scan_owners: dict[str, str] = {}

    def set_scan_owner(self, scan_id: str, owner: str | None) -> None:
        if not owner:
            return
        with self.lock:
            self._scan_owners[scan_id] = owner

    def get_scan_owner(self, scan_id: str) -> str | None:
        with self.lock:
            return self._scan_owners.get(scan_id)

    def _store_scan(self, rows: list[dict[str, Any]], limited: bool, session_id: str) -> str:
        scan_id = uuid.uuid4().hex
        with self.lock:
            self.log_scans[scan_id] = {
                "session_id": session_id,
                "rows": rows,
                "limited": limited,
            }
            while len(self.log_scans) > self._max_log_scans:
                evicted_id, _ = self.log_scans.popitem(last=False)
                self._scan_owners.pop(evicted_id, None)
        return scan_id

    def drop_session_scans(self, session_id: str) -> None:
        with self.lock:
            stale_keys = [k for k, v in self.log_scans.items() if v.get("session_id") == session_id]
            for k in stale_keys:
                self.log_scans.pop(k, None)
                self._scan_owners.pop(k, None)

    def clear(self) -> None:
        with self.lock:
            self.log_scans.clear()
            self._scan_owners.clear()

    def analyze_uploaded_stream(
        self,
        *,
        filename: str,
        stream: Any,
        max_upload_mb: int,
        session_id: str = "",
    ) -> dict[str, Any]:
        from fwmigrate.tsf.log_bundle import bundle
        from fwmigrate.tsf.readable_logs import scan as scan_log

        raw_name = Path(filename).name
        lowered = raw_name.lower()
        if not any(lowered.endswith(ext) for ext in SUPPORTED_LOG_EXTENSIONS):
            raise ValidationError("Unsupported diagnostic file type.")
        max_bytes = int(max_upload_mb) * 1024 * 1024
        raw_bytes = stream.read(max_bytes + 1)
        if len(raw_bytes) > max_bytes:
            raise SourceLimitError(f"Diagnostic file exceeds {max_upload_mb} MB limit.")
        buf = io.BytesIO(raw_bytes)
        if lowered.endswith((".zip", ".tar", ".tgz", ".tar.gz")):
            rows, limited = bundle(buf, raw_name)
        else:
            rows, limited = scan_log(buf, raw_name)
        scan_id = self._store_scan(rows, limited, session_id)
        return build_log_analysis_payload(scan_id, rows, limited, session_id=session_id)

    def analyze_session_file(
        self, session_id: str, rel_path: str, *, start: str = "", end: str = "", cursor: str | None = None
    ) -> dict[str, Any]:
        from fwmigrate.tsf.diagnostic_scan import MAX_LINE_BYTES, MAX_RETAINED_ROWS, MAX_SCAN_BYTES, MAX_SCAN_LINES, local_window
        from fwmigrate.tsf.event_search import search_events

        idx = self._sessions.require_index(session_id)
        entry = idx.file_index.get(rel_path)
        if entry is None:
            raise NotFoundError("Selected TSF file not found.")
        try:
            resolved = entry_path(entry).resolve()
            resolved.relative_to(idx.session_root.resolve())
        except OSError as exc:
            raise ValidationError('Indexed TSF file could not be read safely.') from exc
        except ValueError as exc:
            raise AccessDeniedError("File path is outside session root.") from exc
        try:
            start, end = local_window(start, end)
            rows, stats, continuation = search_events(
                idx, path_filter=rel_path, query="", start=start, end=end, levels=None, cursor=cursor,
                max_bytes=MAX_SCAN_BYTES, max_results=MAX_RETAINED_ROWS, max_line=MAX_LINE_BYTES,
                analysis=True, max_lines=MAX_SCAN_LINES,
            )
        except ValueError as exc:
            raise ValidationError(str(exc)) from exc
        reasons = []
        if stats["stop_reason"] != "complete":
            reasons.append("row_limit" if stats["stop_reason"] == "result_limit" else stats["stop_reason"])
        if stats["parser"] == "unsupported_header":
            reasons.append("unsupported_header")
        if stats["malformed_rows"]:
            reasons.append("malformed_rows")
        if stats["oversized_records"]:
            reasons.append("record_length")
        if stats["long_lines"]:
            reasons.append("line_length")
        if stats["skipped"]:
            reasons.append("skipped")
        coverage = {
            "bytes_read": stats["bytes"], "lines_read": stats["lines_read"], "events_seen": stats["events_examined"],
            "retained": len(rows), "unknown_timestamps": stats["unknown_timestamps"],
            "unknown_excluded": stats["unknown_excluded"], "outside_window": stats["outside_window"],
            "first_timestamp": stats["first_timestamp"], "last_timestamp": stats["last_timestamp"],
            "parser": stats["parser"], "malformed_rows": stats["malformed_rows"],
            "oversized_records": stats["oversized_records"], "reasons": reasons, "complete": not reasons,
            "continuation": continuation, "checkpoint_bytes": stats["checkpoint_bytes"],
        }
        limited = bool(reasons)
        scan_id = self._store_scan(rows, limited, session_id)
        return {**build_log_analysis_payload(scan_id, rows, limited, session_id=session_id), "coverage": coverage}

    def get_scan_rows(self, scan_id: str) -> list[dict[str, Any]]:
        with self.lock:
            entry = self.log_scans.get(scan_id)
            if entry is not None:
                self.log_scans.move_to_end(scan_id)
        if entry is None:
            raise NotFoundError("Diagnostic log scan expired or not found.")
        return entry["rows"]

    def query_rows(
        self,
        scan_id: str,
        *,
        categories: set[str] | None,
        levels: set[str] | None,
        query: str = "",
        view: str = "timeline",
        page: int = 1,
        page_size: int = 250,
    ) -> dict[str, Any]:
        from fwmigrate.tsf.connection_view import conversations
        from fwmigrate.tsf.diagnostic_findings import findings
        from fwmigrate.tsf.log_groups import summarize, trace_groups
        from fwmigrate.tsf.log_review_summary import capture_summary, review_checks, tunnel_summary
        from fwmigrate.tsf.vpn_stages import stages

        rows = self.get_scan_rows(scan_id)
        filtered = filter_log_rows(rows, categories=categories, levels=levels, query=query)
        normalized_view = view.strip().lower()
        bounded_page = max(1, int(page))
        bounded_size = max(1, min(500, int(page_size)))

        if normalized_view == "raw":
            total_pages = max(1, (len(filtered) + bounded_size - 1) // bounded_size)
            bounded_page = min(bounded_page, total_pages)
            start = (bounded_page - 1) * bounded_size
            items = [
                {"File": r["File"], "Line": r["Line"], "Event": r["Event"], "Text": r["Text"],
                 **({"EndLine": r["EndLine"]} if "EndLine" in r else {})}
                for r in filtered[start : start + bounded_size]
            ]
        else:
            ordered = sorted(filtered, key=lambda r: (not bool(r["Timestamp"]), r["Timestamp"], r["Line"]))
            total_pages = max(1, (len(ordered) + bounded_size - 1) // bounded_size)
            bounded_page = min(bounded_page, total_pages)
            start = (bounded_page - 1) * bounded_size
            items = ordered[start : start + bounded_size]

        cat_counts = Counter(r["Category"] for r in filtered)
        return {
            "success": True,
            "total_filtered": len(filtered),
            "page": bounded_page,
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
        }
