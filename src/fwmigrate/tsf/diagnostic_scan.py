"""Bounded diagnostic scanning and local-time window filtering."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime
from itertools import chain
import re
from typing import Any, BinaryIO

from fwmigrate.tsf.cli_logs import cli_header, cli_kind, parse_cli_log
from fwmigrate.tsf.readable_logs import normalize

MAX_SCAN_BYTES = 32 * 1024 * 1024
MAX_SCAN_LINES = 500000
MAX_RETAINED_ROWS = 50000
MAX_LINE_BYTES = 65536
_LOCAL_TIME = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2})?")


def local_window(start: str = "", end: str = "") -> tuple[str, str]:
    """Validate timezone-free, inclusive wall-clock bounds."""
    def parse(value: str) -> str:
        if not isinstance(value, str):
            raise ValueError("Use a date and time without a timezone.")
        if not value:
            return ""
        if not _LOCAL_TIME.fullmatch(value):
            raise ValueError("Use a date and time without a timezone.")
        return datetime.fromisoformat(value).isoformat(sep=" ", timespec="seconds")

    lower, upper = parse(start), parse(end)
    if lower and upper and lower > upper:
        raise ValueError("Start time must be before or equal to end time.")
    return lower, upper


def bounded_lines(
    stream: BinaryIO, stats: dict[str, Any], *, max_bytes: int = MAX_SCAN_BYTES, max_lines: int = MAX_SCAN_LINES
) -> Iterator[tuple[int, str]]:
    """Read complete lines only, with bounded byte and line budgets."""
    while True:
        remaining = max_bytes - stats["bytes_read"]
        if stats["lines_read"] >= max_lines or remaining <= 0:
            probe = stream.read(1)
            stats["bytes_read"] += len(probe)
            if probe:
                stats["reasons"].append("line_limit" if stats["lines_read"] >= max_lines else "byte_limit")
            return
        raw = stream.readline(min(MAX_LINE_BYTES + 1, remaining + 1))
        if not raw:
            return
        stats["bytes_read"] += len(raw)
        if len(raw) > remaining:
            stats["reasons"].append("byte_limit")
            return
        if len(raw) > MAX_LINE_BYTES:
            stats["reasons"].append("line_length")
            return
        if b"\x00" in raw:
            stats["reasons"].append("binary")
            return
        stats["lines_read"] += 1
        yield stats["lines_read"], raw.decode("utf-8", errors="replace")


def scan_diagnostic(
    stream: BinaryIO,
    filename: str,
    *,
    start: str = "",
    end: str = "",
    max_bytes: int = MAX_SCAN_BYTES,
    max_lines: int = MAX_SCAN_LINES,
    max_rows: int = MAX_RETAINED_ROWS,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Filter before retaining rows. Coverage describes only the scanned prefix."""
    start, end = local_window(start, end)
    stats: dict[str, Any] = {
        "bytes_read": 0, "lines_read": 0, "events_seen": 0, "retained": 0,
        "unknown_timestamps": 0, "outside_window": 0, "unknown_excluded": 0,
        "first_timestamp": "", "last_timestamp": "", "reasons": [], "parser": "generic",
        "malformed_rows": 0, "oversized_records": 0,
    }
    lines = bounded_lines(stream, stats, max_bytes=max_bytes, max_lines=max_lines)
    kind = cli_kind(filename)
    first = next(lines, None)
    while first is not None and not first[1].strip():
        first = next(lines, None)
    if first is None:
        if kind and not stats["reasons"]:
            stats["parser"] = "unsupported_header"
            stats["reasons"].append("unsupported_header")
        return [], {**stats, "retained": 0, "complete": not stats["reasons"]}
    all_lines = chain([first], lines)
    header = cli_header(kind, first[1].rstrip("\r\n")) if kind else None
    parser_info: dict[str, Any] = {}
    if header:
        events = parse_cli_log(all_lines, filename, parser_info)
    else:
        if kind:
            stats["parser"] = "unsupported_header"
            stats["reasons"].append("unsupported_header")
        def generic_events() -> Iterator[dict[str, Any]]:
            for number, line in all_lines:
                if line.strip():
                    row = normalize(line, number, filename)
                    if kind:
                        row["Level"] = "unknown"
                    yield row

        events = generic_events()

    rows: list[dict[str, Any]] = []
    for row in events:
        stats["events_seen"] += 1
        stamp = row["Timestamp"]
        if stamp:
            try:
                parsed = datetime.fromisoformat(stamp)
                if parsed.tzinfo is not None:
                    raise ValueError("Timezone is unknown.")
                stamp = parsed.isoformat(sep=" ")
            except ValueError:
                stamp = row["Timestamp"] = ""
        if stamp:
            if not stats["first_timestamp"] or stamp < stats["first_timestamp"]:
                stats["first_timestamp"] = stamp
            if stamp > stats["last_timestamp"]:
                stats["last_timestamp"] = stamp
        else:
            stats["unknown_timestamps"] += 1
        if start or end:
            if not stamp:
                stats["unknown_excluded"] += 1
                continue
            if (start and stamp < start) or (end and stamp > end):
                stats["outside_window"] += 1
                continue
        if len(rows) >= max_rows:
            stats["reasons"].append("row_limit")
            break
        rows.append(row)
    if header:
        stats["parser"] = header.kind
        stats["malformed_rows"] = parser_info.get("malformed_rows", 0)
        stats["oversized_records"] = parser_info.get("oversized_records", 0)
        if stats["malformed_rows"]:
            stats["reasons"].append("malformed_rows")
        if stats["oversized_records"]:
            stats["reasons"].append("record_length")
    stats["retained"] = len(rows)
    stats["complete"] = not stats["reasons"]
    return rows, stats
