"""Bounded logical-event search over an extracted TSF session."""

from __future__ import annotations

from collections import OrderedDict
from datetime import datetime
from pathlib import Path
import re

from fwmigrate.tsf.archive_storage import entry_path

from fwmigrate.tsf.cli_logs import cli_kind, parse_cli_log, read_cli_header
from fwmigrate.tsf.log_index import Checkpoint, decode_cursor, encode_cursor, session_log_index
from fwmigrate.tsf.process_clock import is_process_log, process_clock
from fwmigrate.tsf.readable_logs import normalize, redact

_STAMP = re.compile(r"\b\d{4}[-/]\d{2}[-/]\d{2}[ T]\d{2}:\d{2}:\d{2}\b")
_LEVEL = re.compile(r"\b(critical|error|warning|warn|info|debug)\b", re.I)
_DEFAULT = {"critical", "error", "warning", "failed"}


def _generic_row(path, number, line, named):
    stamp, offset = process_clock(path, line)
    verified = bool(stamp)
    match = _STAMP.search(line)
    if match and not stamp:
        try:
            stamp = datetime.fromisoformat(match[0].replace("/", "-")).isoformat(sep=" ")
        except ValueError:
            pass
    hint = _LEVEL.search(line) if not named else None
    safe = redact(line)
    return {"File": path, "Line": number, "EndLine": number, "Text": safe, "Context": safe[:2000],
            "Timestamp": stamp, "Level hint": hint[0].lower() if hint else "unknown",
            "Clock": "Process local" if verified else "Unverified", "Clock offset": offset,
            "Level source": "hint" if hint else "unknown"}


def search_events(state, *, path_filter, query, start, end, levels, cursor, max_bytes, max_results, max_line,
                  analysis=False, max_lines=None, exact_path=False, include_unknown=False,
                  clock_aware=False, max_uncertain=None, row_filter=None, filter_key=None, metadata_only=False):
    filters = [path_filter, query, start, end, levels, analysis, exact_path, include_unknown]
    if clock_aware or max_uncertain is not None:
        filters.extend([clock_aware, max_uncertain])
    if row_filter is not None:
        filters.append(filter_key)
    if metadata_only:
        filters.append("metadata_only")
    if cursor is not None and not isinstance(cursor, str):
        raise ValueError("Invalid or expired search continuation.")
    position = decode_cursor(state, filters, cursor) if cursor else (0, 0, 1)
    entries = sorted(state.file_index.values(), key=lambda e: (not e.name.lower().startswith("techsupport"), e.rel_path))
    entries = [e for e in entries if (e.rel_path == path_filter if analysis or exact_path else path_filter.casefold() in e.rel_path.casefold())]
    if position[0] > len(entries):
        raise ValueError("Invalid or expired search continuation.")
    root = Path(state.session_root).resolve()
    terms = [t.strip().casefold() for t in query.split(",") if t.strip()]
    default = set(terms) == _DEFAULT
    stats = {"files": 0, "bytes": 0, "skipped": 0, "limited": False, "long_lines": 0,
             "stop_reason": "complete", "checkpoint_bytes": 0, "events_examined": 0,
             "malformed_rows": 0, "oversized_records": 0, "lines_read": 0,
             "unknown_timestamps": 0, "unknown_excluded": 0, "outside_window": 0,
             "first_timestamp": "", "last_timestamp": "", "parser": "generic"}
    rows = []
    uncertain_count = 0
    index = session_log_index(state)
    next_position = None

    for file_no in range(position[0], len(entries)):
        if getattr(state, "cancelled", False):
            stats.update(limited=True, stop_reason="cancelled")
            break
        entry = entries[file_no]
        offset, line_no = position[1:] if file_no == position[0] else (0, 1)
        try:
            path = Path(entry_path(entry)).resolve()
            if not path.is_relative_to(root) or not path.is_file():
                stats["skipped"] += 1
                continue
            stat = path.stat()
            fingerprint = (entry.rel_path, stat.st_size, stat.st_mtime_ns)
            with path.open("rb") as fh:
                kind = cli_kind(entry.rel_path)
                header, first = read_cli_header(fh, kind, max_line) if kind else (None, b"")
                if header:
                    stats["parser"] = header.kind
                elif kind:
                    stats["parser"] = "unsupported_header"
                if header and offset == 0:
                    offset, line_no = len(first), 2
                    stats["bytes"] += len(first)
                    stats["lines_read"] += 1
                fh.seek(offset)
                stats["files"] += 1
                while offset < stat.st_size:
                    if getattr(state, "cancelled", False):
                        stats.update(limited=True, stop_reason="cancelled")
                        break
                    indexed = bool(header or (clock_aware and is_process_log(entry.rel_path)))
                    block = index.get(fingerprint, offset) if indexed else None
                    if block and metadata_only:
                        stats["checkpoint_bytes"] += block.end - block.start
                        stats["unknown_timestamps"] += block.unknown
                        if block.earliest:
                            stats["first_timestamp"] = min(stats["first_timestamp"] or block.earliest, block.earliest)
                            stats["last_timestamp"] = max(stats["last_timestamp"], block.latest)
                        offset, line_no = block.end, block.next_line
                        fh.seek(offset)
                        continue
                    if block and (not include_unknown or not block.unknown) and block.outside(start, end):
                        stats["checkpoint_bytes"] += block.end - block.start
                        offset, line_no = block.end, block.next_line
                        fh.seek(offset)
                        continue
                    block_start, block_line = offset, line_no
                    earliest = latest = ""
                    block_unknown = 0
                    positions = OrderedDict()
                    read = {"line": line_no - 1, "cut": False, "last": line_no - 1, "reason": "byte_limit"}

                    def lines():
                        while fh.tell() < stat.st_size:
                            if max_lines is not None and stats["lines_read"] >= max_lines:
                                read.update(cut=True, reason="line_limit")
                                return
                            if getattr(state, "cancelled", False):
                                read["cut"] = True
                                return
                            remaining = max_bytes - stats["bytes"]
                            if remaining <= 0:
                                read["cut"] = True
                                return
                            before = fh.tell()
                            raw = fh.readline(min(max_line + 1, remaining))
                            stats["bytes"] += len(raw)
                            if not raw:
                                return
                            if not raw.endswith(b"\n") and fh.tell() < stat.st_size:
                                if len(raw) <= max_line and remaining <= max_line:
                                    fh.seek(before)
                                    read["cut"] = True
                                    return
                                stats["long_lines"] += 1
                                while not raw.endswith(b"\n") and fh.tell() < stat.st_size:
                                    left = max_bytes - stats["bytes"]
                                    if left <= 0:
                                        fh.seek(before)
                                        read["cut"] = True
                                        return
                                    raw = fh.readline(min(max_line + 1, left))
                                    stats["bytes"] += len(raw)
                                read["line"] += 1
                                read["last"] = read["line"]
                                continue
                            read["line"] += 1
                            read["last"] = read["line"]
                            stats["lines_read"] += 1
                            positions[read["line"]] = (before, fh.tell())
                            if len(positions) > 65540:
                                positions.popitem(last=False)
                            yield read["line"], raw.decode("utf-8", "replace").rstrip("\r\n")

                    source = lines()
                    info = {}
                    if header:
                        window = (lambda stamp: False) if metadata_only else (lambda stamp: (not start or stamp >= start) and (not end or stamp <= end)) if (
                            start or end) and header.kind != "alarm" else None
                        events = parse_cli_log(source, entry.rel_path, info, header=header, record_window=window)
                    elif analysis and not clock_aware:
                        def generic_events():
                            for n, line in source:
                                if line.strip():
                                    row = normalize(line, n, entry.rel_path)
                                    if kind:
                                        row["Level"] = "unknown"
                                    yield row
                        events = generic_events()
                    else:
                        events = (_generic_row(entry.rel_path, n, line, bool(kind)) for n, line in source if line.strip())
                    restart = False
                    for row in events:
                        first_line, last_line = row["Line"], row.get("EndLine", row["Line"])
                        if read["cut"] and last_line == read["last"] and header:
                            break
                        if first_line not in positions or last_line not in positions:
                            stats["skipped"] += 1
                            continue
                        before = positions[first_line][0]
                        after = positions[last_line][1]
                        offset, line_no = after, last_line + 1
                        while positions and next(iter(positions)) <= last_line:
                            positions.popitem(last=False)
                        stamp = row.get("Timestamp", "")
                        clock = ("Source local" if header and stamp else row.get("Clock", "Unverified"))
                        if clock_aware and clock == "Unverified":
                            stamp = ""
                        if stamp:
                            try:
                                parsed = datetime.fromisoformat(stamp)
                                if parsed.tzinfo is not None:
                                    raise ValueError
                                stamp = parsed.isoformat(sep=" ")
                            except ValueError:
                                stamp = ""
                        if stamp:
                            stats["first_timestamp"] = min(stats["first_timestamp"] or stamp, stamp)
                            stats["last_timestamp"] = max(stats["last_timestamp"], stamp)
                        else:
                            stats["unknown_timestamps"] += 1
                            block_unknown += 1
                        if stamp:
                            earliest = min(earliest, stamp) if earliest else stamp
                            latest = max(latest, stamp)
                        stats["events_examined"] += 1
                        level = row.get("Level", row.get("Level hint", "unknown"))
                        source_level = "verified" if header and level != "unknown" else (
                            row.get("Level source", "unknown") if not header else "unknown")
                        text = row["Text"]
                        match = not row.get("_outside") and (not terms or any(t in text.casefold() for t in terms) or (
                            default and header and header.kind == "system" and level in {"high", "critical"})
                        )
                        in_window = not ((start and (not stamp or stamp < start)) or (end and (not stamp or stamp > end)))
                        if include_unknown and not stamp:
                            in_window = True
                        if not in_window:
                            stats["unknown_excluded" if not stamp else "outside_window"] += 1
                        if not metadata_only and match and in_window and (levels is None or level in levels) and (
                            row_filter is None or row_filter(row)
                        ):
                            if max_uncertain is not None and clock == "Unverified":
                                if uncertain_count >= max_uncertain:
                                    stats.update(limited=True, stop_reason="uncertain_limit")
                                    next_position = (file_no, before, first_line)
                                    break
                                uncertain_count += 1
                            if analysis:
                                rows.append({**row, "Timestamp": stamp, "EndLine": last_line,
                                             **({"Clock": clock} if clock_aware else {})})
                            else:
                                rows.append({"File": entry.rel_path, "Line": first_line, "EndLine": last_line,
                                         "Text": text[:max_line], "Context": row.get("Context", text)[:16000],
                                         "Timestamp": stamp, "Level hint": level, "Level source": source_level,
                                         **({"Clock": clock, "Clock offset": row.get("Clock offset", "")}
                                            if clock_aware else {})})
                        if (header or (clock_aware and is_process_log(entry.rel_path))) and offset - block_start >= 1024 * 1024:
                            index.put(fingerprint, Checkpoint(block_start, block_line, offset, line_no,
                                                              earliest, latest, block_unknown))
                            restart = True
                            break
                        if len(rows) >= max_results or stats["bytes"] >= max_bytes:
                            reason = "result_limit" if len(rows) >= max_results else "byte_limit"
                            stats.update(limited=True, stop_reason=reason)
                            next_position = (file_no, offset, line_no)
                            break
                    if stats["limited"]:
                        stats["malformed_rows"] += info.get("malformed_rows", 0)
                        stats["oversized_records"] += info.get("oversized_records", 0)
                        break
                    stats["malformed_rows"] += info.get("malformed_rows", 0)
                    stats["oversized_records"] += info.get("oversized_records", 0)
                    if restart:
                        fh.seek(offset)
                        continue
                    if read["cut"]:
                        stats.update(limited=True, stop_reason="cancelled" if getattr(state, "cancelled", False) else read["reason"])
                        next_position = (file_no, offset, line_no)
                        break
                    if (header or (clock_aware and is_process_log(entry.rel_path))) and offset > block_start:
                        index.put(fingerprint, Checkpoint(block_start, block_line, offset, line_no,
                                                          earliest, latest, block_unknown))
                    offset = stat.st_size
                if stats["limited"]:
                    break
        except OSError:
            stats["skipped"] += 1
        if stats["limited"]:
            break
    continuation = encode_cursor(state, filters, next_position) if next_position and stats["stop_reason"] != "cancelled" else None
    return rows, stats, continuation
