"""Transport-independent TSF file search, smart search, and event search services."""

from __future__ import annotations

from collections import Counter
from datetime import datetime
import re
from typing import Any

from fwmigrate.application.errors import NotFoundError, ValidationError

SEARCH_LIMIT = 300
_EVENT_TS_RE = re.compile(r"\b\d{4}[-/]\d{2}[-/]\d{2}[ T]\d{2}:\d{2}:\d{2}\b")
_EVENT_LVL_RE = re.compile(r"\b(critical|error|warning|warn|info|debug)\b", re.I)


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
    res = preview_file(entry.abs_path, index_pages=False)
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


def search_tsf_events(idx: Any, *, path_filter: str = "show_log_system", query: str = "") -> dict[str, Any]:
    from fwmigrate.tsf.smart_search import search as smart_search_run

    cleaned = query.strip()
    if not cleaned:
        raise ValidationError("Enter event keywords.")
    rows, stats = smart_search_run(idx, cleaned, path_filter=path_filter, context=5)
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
    return {
        "success": True,
        "events": events,
        "stats": stats,
        "levels": sorted(level_set),
        "hourly_counts": [{"hour": h, "count": hourly[h]} for h in sorted(hourly)],
    }
