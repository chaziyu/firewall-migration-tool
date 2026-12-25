"""Transport-independent TSF file search, smart search, and event search services."""

from __future__ import annotations

from collections import Counter
from datetime import datetime
import re
from typing import Any

from fwmigrate.tsf.archive_storage import entry_path

from fwmigrate.application.errors import NotFoundError, ValidationError

SEARCH_LIMIT = 300
_EVENT_TS_RE = re.compile(r"\b\d{4}[-/]\d{2}[-/]\d{2}[ T]\d{2}:\d{2}:\d{2}\b")
_EVENT_LVL_RE = re.compile(r"\b(critical|error|warning|warn|info|debug)\b", re.I)
_FILTER_TS_RE = re.compile(r"\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}(?::\d{2})?")
_FILTER_LEVEL_RE = re.compile(r"[a-z][a-z0-9_-]{0,31}")


def _event_time_filter(value: Any, label: str) -> str:
    if value is None or value == "":
        return ""
    if not isinstance(value, str) or not _FILTER_TS_RE.fullmatch(value):
        raise ValidationError(f"Invalid {label} timestamp. Use a local date and time without a timezone.")
    try:
        return datetime.fromisoformat(value).isoformat(sep=" ", timespec="seconds")
    except ValueError as exc:
        raise ValidationError(f"Invalid {label} timestamp.") from exc


def _event_level_filter(value: Any) -> list[str] | None:
    if value is None:
        return None
    if not isinstance(value, list) or len(value) > 64:
        raise ValidationError("Event levels must be a list of at most 64 names.")
    if any(not isinstance(level, str) or not _FILTER_LEVEL_RE.fullmatch(level.casefold()) for level in value):
        raise ValidationError("Invalid event level.")
    return sorted({level.casefold() for level in value})


def search_tsf_file(
    idx: Any,
    rel_path: str,
    *,
    query: str,
    max_matches: int = 200,
) -> dict[str, Any]:
    from fwmigrate.tsf.file_preview import preview_file, search_in_file

    entry = idx.file_index.get(rel_path)
    if entry is None:
        raise NotFoundError("File not found in TSF archive.")

    q = query.strip()
    if not q:
        return {"success": True, "rel_path": rel_path, "matches": []}

    bounded = max(1, min(500, int(max_matches)))
    try:
        res = preview_file(entry_path(entry), index_pages=False)
    except OSError as exc:
        raise ValidationError('Indexed TSF file could not be read safely.') from exc
    if not res.success:
        raise ValidationError(res.error or "File cannot be searched.")

    hits = search_in_file(res, q, max_matches=bounded)
    return {
        "success": True,
        "rel_path": rel_path,
        "matches": [{"line_number": ln, "line_text": txt} for ln, txt in hits],
    }


def search_tsf_archive(idx: Any, *, mode: str = "filename", query: str = "") -> dict[str, Any]:
    from fwmigrate.tsf.file_preview import human_size
    from fwmigrate.tsf.indexer import search_content
    from fwmigrate.tsf.search import search_by_filename

    normalized_mode = mode.strip().lower()
    cleaned = query.strip()
    if not cleaned:
        return {"success": True, "mode": normalized_mode, "results": []}

    if normalized_mode == "content":
        matches = search_content(idx, cleaned, max_results=SEARCH_LIMIT)
        return {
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
        }

    files = search_by_filename(idx, cleaned)[:SEARCH_LIMIT]
    return {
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
    }


def smart_search_tsf(
    idx: Any,
    *,
    query: str,
    mode: str = "Any keyword",
    scope: str = "All files",
    path_filter: str = "",
    context: int = 5,
) -> dict[str, Any]:
    from fwmigrate.tsf.smart_search import search as smart_search_run

    cleaned = query.strip()
    if not cleaned:
        raise ValidationError("Enter a keyword or phrase.")
    normalized_mode = mode if mode in {"Any keyword", "All keywords", "Exact phrase"} else "Any keyword"
    normalized_scope = scope if scope in {"All files", "Filename and path"} else "All files"
    bounded_context = max(0, min(20, int(context)))
    rows, stats = smart_search_run(
        idx,
        cleaned,
        mode=normalized_mode,
        scope=normalized_scope,
        path_filter=path_filter,
        context=bounded_context,
    )
    return {"success": True, "query": cleaned, "matches": rows, "stats": stats}


def search_tsf_events(
    idx: Any, *, path_filter: str = "show_log_system", query: str = "",
    from_ts: str | None = None, to_ts: str | None = None, levels: list[str] | None = None,
    cursor: str | None = None,
) -> dict[str, Any]:
    from fwmigrate.tsf.event_search import search_events
    from fwmigrate.tsf import smart_search

    if not isinstance(query, str) or len(query) > 4096 or not isinstance(path_filter, str) or len(path_filter) > 4096:
        raise ValidationError("Invalid event search.")
    cleaned = query.strip()
    start = _event_time_filter(from_ts, "from")
    end = _event_time_filter(to_ts, "to")
    if start and end and start > end:
        raise ValidationError("The from timestamp must be before or equal to the to timestamp.")
    selected = _event_level_filter(levels)
    if not any(term.strip() for term in cleaned.split(",")) and not (start or end or selected):
        raise ValidationError("Enter keywords, a time bound, or a severity filter.")
    filters = {"query": cleaned, "path_filter": path_filter, "from_ts": start, "to_ts": end, "levels": selected}
    if selected == []:
        rows, stats, continuation = [], {"files": 0, "bytes": 0, "skipped": 0, "limited": False,
            "long_lines": 0, "stop_reason": "no_levels", "checkpoint_bytes": 0, "events_examined": 0}, None
    else:
        try:
            rows, stats, continuation = search_events(idx, path_filter=path_filter, query=cleaned,
                start=start, end=end, levels=selected, cursor=cursor, max_bytes=smart_search.MAX_BYTES,
                max_results=smart_search.MAX_RESULTS, max_line=smart_search.MAX_LINE)
        except ValueError as exc:
            raise ValidationError(str(exc)) from exc
    stats.update({"max_results": smart_search.MAX_RESULTS, "max_bytes": smart_search.MAX_BYTES})
    hourly: Counter[str] = Counter()
    level_set = set()
    for row in rows:
        level_set.add(row["Level hint"])
        if row["Timestamp"]:
            hourly[row["Timestamp"][:13]] += 1
    rows.sort(key=lambda r: (not bool(r["Timestamp"]), r["Timestamp"], r["File"], r["Line"]))
    return {"success": True, "events": rows, "stats": stats, "filters": filters,
            "levels": sorted(level_set), "continuation": continuation,
            "hourly_counts": [{"hour": h, "count": hourly[h]} for h in sorted(hourly)]}


def check_tsf_log_coverage(idx, *, continuation=None):
    from fwmigrate.tsf.log_coverage import check_log_coverage

    return check_log_coverage(idx, continuation=continuation)
