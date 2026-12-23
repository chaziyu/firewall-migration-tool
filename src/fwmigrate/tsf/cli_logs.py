"""Streaming reader for supported PAN-OS TSF CLI log tables."""

from __future__ import annotations

import csv
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field, replace
from datetime import datetime
from pathlib import PurePosixPath
import re
from typing import Any

from fwmigrate.tsf.readable_logs import normalize, redact

_STAMP = re.compile(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}")
_DATE_START = re.compile(r"^\d{4}[/\-]")
_SEPARATOR = re.compile(r"^[\s=\-]+$")
_KINDS = {"system": "System", "config": "Config", "globalprotect": "GlobalProtect", "alarm": "Alarm"}
_HEADERS = {
    "system": ("Time", "Severity", "Subtype", "Description"),
    "config": ("Time", "Host", "Command", "Admin", "Client", "Result"),
    "globalprotect": ("Time", "Portal/Gateway", "Status", "Event", "Region"),
}
_MAX_RECORD_CHARS = 65536
_OPTIONAL_COLUMNS = {
    "globalprotect": ("Gateway", "Host Name", "Session ID", "Client", "Reason"),
    "config": ("Configuration Path", "Path"),
}


@dataclass(frozen=True)
class CliHeader:
    kind: str
    columns: dict[str, int]
    continuation_columns: dict[str, int] = field(default_factory=dict)


def cli_kind(filename: str) -> str | None:
    """Recognize only the named CLI log files."""
    name = PurePosixPath(filename.replace("\\", "/")).name.lower()
    return next((kind for kind in _KINDS if name == f"show_log_{kind}.txt"), None)


def cli_header(kind: str, line: str) -> CliHeader | None:
    """Find required column labels in order, retaining their actual offsets."""
    if kind == "alarm":
        if "," not in line:
            return None
        labels = [part.strip().casefold() for part in next(csv.reader([line]))]
        if "receive time" in labels and "description" in labels:
            return CliHeader(kind, {})
        return None
    labels = _HEADERS.get(kind)
    if not labels or not line.startswith("Time"):
        return None
    columns: dict[str, int] = {}
    offset = 0
    for label in labels:
        match = re.search(r"(?<!\w)" + re.escape(label) + r"(?!\w)", line[offset:], re.I)
        if not match:
            return None
        columns[label] = offset + match.start()
        offset += match.end()
    if kind == "globalprotect":
        suffix = line[offset:]
        combined = re.search(r"(?<!\w)Source User(?!\w)", suffix, re.I)
        if combined:
            columns["Source User"] = offset + combined.start()
            offset += combined.end()
        else:
            for label in ("Source", "User"):
                match = re.search(r"(?<!\w)" + label + r"(?!\w)", line[offset:], re.I)
                if not match:
                    return None
                columns[label] = offset + match.start()
                offset += match.end()
    for label in _OPTIONAL_COLUMNS.get(kind, ()):
        if label == "Path" and "Configuration Path" in columns:
            continue
        match = re.search(r"(?<!\w)" + re.escape(label) + r"(?!\w)", line[offset:], re.I)
        if match:
            columns[label] = offset + match.start()
    return CliHeader(kind, columns)


def cli_continuation_header(line: str) -> dict[str, int]:
    """Recognize the second line of the GlobalProtect table header."""
    labels = ("Host Name", "Public IPv4", "Public IPv6", "Auth Method", "Error")
    if not re.match(r"^Host\s+Name\s{2,}", line, re.I):
        return {}
    columns = {}
    offset = 0
    for label in labels:
        match = re.search(r"(?<!\w)" + re.escape(label).replace(r"\ ", r"\s+") + r"(?!\w)",
                          line[offset:], re.I)
        if not match:
            return {}
        columns[label] = offset + match.start()
        offset += match.end()
    return columns


def read_cli_header(file, kind: str, max_line: int) -> tuple[CliHeader | None, bytes]:
    """Read the bounded header even when a scan resumes after the table start."""
    first = file.readline(max_line + 1)
    header = cli_header(kind, first.decode("utf-8", "replace").rstrip("\r\n"))
    if header and kind == "globalprotect":
        for _ in range(8):
            raw = file.readline(max_line + 1)
            if not raw:
                break
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            columns = cli_continuation_header(line)
            if columns:
                header = replace(header, continuation_columns=columns)
                break
            if _DATE_START.match(line):
                break
    return header, first


def _column_values(line: str, columns: dict[str, int]) -> dict[str, str]:
    """Keep independently aligned columns and discard ambiguous boundaries."""
    ordered = sorted(columns.items(), key=lambda item: item[1])
    unsafe = set()
    for i, (_, offset) in enumerate(ordered[1:], 1):
        if 0 < offset < len(line) and not line[offset - 1].isspace() and not line[offset].isspace():
            unsafe.update((i - 1, i))
    values = {}
    for i, (label, offset) in enumerate(ordered):
        stop = ordered[i + 1][1] if i + 1 < len(ordered) else len(line)
        values[label] = "" if i in unsafe else redact(line[offset:stop].strip())[:256]
    return values


def cli_timestamp(text: str) -> str:
    match = _STAMP.match(text)
    if match:
        try:
            return datetime.strptime(match[0], "%Y/%m/%d %H:%M:%S").isoformat(sep=" ")
        except ValueError:
            pass
    return ""


def system_level(header: CliHeader, line: str) -> str:
    """Read the system severity column when the row has the expected shape."""
    stamp = _STAMP.match(line)
    if header.kind != "system" or not stamp:
        return "unknown"
    cols = header.columns
    if (cols["Severity"] < stamp.end() or len(line) < cols["Subtype"]
            or line[stamp.end() : cols["Severity"]].strip()
            or not line[cols["Subtype"] : cols["Description"]].strip()):
        return "unknown"
    value = line[cols["Severity"] : cols["Subtype"]].strip()
    return value.lower() if re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]*", value) else "unknown"


def cli_row(header: CliHeader, text: str, filename: str, start: int, end: int) -> dict[str, Any]:
    """Normalize a table row using only explicit columns for severity."""
    safe = redact(text)
    row = normalize(safe, start, filename)
    first = text.split("\n", 1)[0]
    stamp_text = first
    if header.kind == "alarm":
        match = re.search(r"\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}", first[:50])
        stamp_text = match[0] if match else ""
    level = "unknown"
    event = ""
    if header.kind == "system":
        cols = header.columns
        level = system_level(header, first)
        event = first[cols["Description"] :].strip()
    if header.kind in {"globalprotect", "config"}:
        for label, value in _column_values(first, header.columns).items():
            if label != "Time":
                row["CLI " + label] = value
        if header.kind == "globalprotect":
            event = row.get("CLI Event", "")
            if header.continuation_columns:
                for line in text.split("\n")[1:]:
                    if len(line) > header.continuation_columns["Public IPv4"] and not _SEPARATOR.fullmatch(line):
                        for label, value in _column_values(line, header.continuation_columns).items():
                            row["CLI " + label] = value
                        break
    row.update({
        "Timestamp": cli_timestamp(stamp_text),
        "Level": level,
        "Category": _KINDS[header.kind],
        "Event": redact(event) if event else safe[:500],
        "Text": safe,
        "Context": safe,
        "EndLine": end,
    })
    return row


def parse_cli_log(
    lines: Iterable[tuple[int, str]], filename: str, diagnostics: dict[str, Any] | None = None,
    *, header: CliHeader | None = None, record_window=None,
) -> Iterator[dict[str, Any]]:
    """Yield rows from numbered lines. Unknown headers and malformed rows are counted."""
    info = diagnostics if diagnostics is not None else {}
    kind = cli_kind(filename)
    info.update({"status": "unsupported_header", "malformed_rows": 0, "oversized_records": 0,
                 "header_lines": 0, "continuation_lines": 0, "invalid_timestamps": 0,
                 "unrecognized_lines": 0, "short_continuations": 0})
    if header is not None:
        info["status"] = "supported"
    parts: list[str] = []
    start = end = size = 0
    seen_row = False
    seen_secondary_header = bool(header and header.continuation_columns)

    def record():
        text = "\n".join(parts)
        stamp = cli_timestamp(parts[0])
        if record_window and stamp and not record_window(stamp):
            return {"Line": start, "EndLine": end, "Timestamp": stamp, "Text": "", "_outside": True}
        return cli_row(header, text, filename, start, end)

    for number, raw in lines:
        line = raw.rstrip("\r\n")
        if not line.strip():
            continue
        if header is None:
            header = cli_header(kind, line) if kind else None
            if header is None:
                return
            info["status"] = "supported"
            continue
        if header.kind == "globalprotect" and (columns := cli_continuation_header(line)):
            header = replace(header, continuation_columns=columns)
            seen_secondary_header = True
            info["header_lines"] += 1
            continue
        if (
            (line.startswith("Time") and cli_header(header.kind, line))
            or (header.kind == "alarm" and "receive time" in line.casefold() and cli_header(header.kind, line))
            or _SEPARATOR.fullmatch(line)
        ):
            continue
        alarm_stamp = (
            re.search(r"\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}", line[:50])
            if header.kind == "alarm" else None
        )
        is_row = bool(_DATE_START.match(line) or alarm_stamp)
        if is_row:
            seen_row = True
            stamp_text = alarm_stamp[0] if alarm_stamp else line
            if not cli_timestamp(stamp_text):
                info["malformed_rows"] += 1
                info["invalid_timestamps"] += 1
            if parts:
                yield record()
            parts = [line]
            start = end = number
            size = len(line)
            continue
        if header.kind == "globalprotect" and not seen_row and (
            re.match(r"^Host\s+Name\s{2,}", line) or (seen_secondary_header and len(line) <= 12)
        ):
            info["header_lines"] += 1
            continue
        if header.kind in {"globalprotect", "config"} and parts and (
            line.startswith(" " * 20) or len(line) <= 12
            or (header.kind == "globalprotect" and header.continuation_columns
                and len(line) > header.continuation_columns["Public IPv4"])
        ):
            if size + len(line) + 1 <= _MAX_RECORD_CHARS:
                parts.append(line)
                end = number
                size += len(line) + 1
                info["continuation_lines"] += 1
                if len(line) <= 12:
                    info["short_continuations"] += 1
            else:
                info["oversized_records"] += 1
                parts = []
            continue
        if parts:
            yield record()
            parts = []
        info["malformed_rows"] += 1
        info["unrecognized_lines"] += 1
    if parts:
        yield record()
