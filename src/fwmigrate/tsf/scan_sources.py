"""Fair, bounded, resumable scans for TSF investigations."""

from collections import defaultdict

from fwmigrate.tsf.event_search import search_events
from fwmigrate.tsf.log_index import decode_scan_cursor, encode_scan_cursor

SOURCE_BYTES = 8 * 1024 * 1024
TOTAL_BYTES = 8 * 1024 * 1024
SOURCE_ROWS = 1000
TOTAL_ROWS = 6000
TOTAL_UNCERTAIN = 500
MAX_SOURCES = 24


def fair_sources(sources):
    """Interleave categories so a busy subsystem cannot consume the source limit."""
    groups = defaultdict(list)
    for category, path, status in sources:
        groups[category].append((category, path, status))
    result = []
    for i in range(max((len(group) for group in groups.values()), default=0)):
        result.extend(group[i] for group in groups.values() if i < len(group))
        if len(result) >= MAX_SOURCES:
            break
    return result[:MAX_SOURCES]


def scan_sources(index, sources, *, scope, start, end, continuation=None, source=None, analysis=False,
                 total_bytes=TOTAL_BYTES, total_rows=TOTAL_ROWS, row_filter=None, filter_key=None, metadata_only=False):
    if source is not None:
        if not isinstance(source, str) or source not in {path for _, path, _ in sources}:
            raise ValueError("Invalid investigation source.")
        sources = [item for item in sources if item[1] == source]
    selected = fair_sources(sources)
    paths = {path for _, path, status in selected if status != "Unsupported"}
    scope = [scope, start, end, source, analysis, sorted(paths)]
    positions = decode_scan_cursor(index, scope, continuation) if continuation else None
    if positions is not None and not set(positions).issubset(paths):
        raise ValueError("Invalid investigation source continuation.")
    remaining = {}
    coverage, rows = [], []
    count = max(1, len(selected))
    byte_limit = min(SOURCE_BYTES, max(65537, total_bytes // count))
    row_limit = min(SOURCE_ROWS, max(1, total_rows // count))
    unknown_limit = max(1, TOTAL_UNCERTAIN // count)
    scanned_bytes = 0
    for category, path, status in selected:
        item = {"file": path, "category": category, "count": 0, "status": "Not scanned"}
        coverage.append(item)
        if status == "Unsupported":
            item["status"] = "Unsupported"
            continue
        if positions is not None and path not in positions:
            item["status"] = "Scanned"
            continue
        batch, stats, cursor = search_events(
            index, path_filter=path, query="", start=start, end=end, levels=None,
            cursor=positions.get(path) if positions is not None else None,
            max_bytes=byte_limit, max_results=row_limit, max_line=65536, analysis=analysis,
            exact_path=True, include_unknown=True, clock_aware=True, max_uncertain=unknown_limit,
            row_filter=row_filter, filter_key=filter_key, metadata_only=metadata_only,
        )
        if stats["parser"] == "unsupported_header":
            item.update(status="Unsupported", bytes=stats["bytes"], reason="unsupported_header")
            continue
        scanned_bytes += stats["bytes"]
        rows.extend((category, row) for row in batch)
        if cursor:
            remaining[path] = cursor
        partial = cursor or any(stats.get(key) for key in ("skipped", "malformed_rows", "oversized_records"))
        item.update(count=len(batch), bytes=stats["bytes"], examined=stats["events_examined"],
                    status="Cancelled" if stats["stop_reason"] == "cancelled" else "Partial" if partial else "Scanned",
                    reason=stats["stop_reason"])
        if metadata_only:
            item.update(first=stats["first_timestamp"], last=stats["last_timestamp"],
                        unknown=stats["unknown_timestamps"])
    token = encode_scan_cursor(index, scope, remaining) if remaining else None
    progress = {"sources": len(selected), "remaining": len(remaining), "bytes": scanned_bytes,
                "complete": not remaining and not any(item["status"] == "Cancelled" for item in coverage),
                "omitted": max(0, len(sources) - len(selected))}
    return rows, coverage, token, progress
