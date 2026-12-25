"""Bounded, offline search over extracted TSF files (including extensionless and large logs)."""

from __future__ import annotations

from collections import deque
from collections.abc import Callable
from pathlib import Path

from fwmigrate.tsf.archive_storage import entry_path

MAX_BYTES = 256 * 1024 * 1024
MAX_LINE = 65536
MAX_RESULTS = 1000


def search(
    state,
    query: str,
    mode: str = "Any keyword",
    scope: str = "All files",
    path_filter: str = "",
    context: int = 5,
    extra_match: Callable[[str, str], bool] | None = None,
    match_fields: Callable[[str, str], dict | None] | None = None,
    sanitize: Callable[[str], str] | None = None,
    text_limit: int = 4000,
) -> tuple[list[dict], dict]:
    """Scan extracted TSF files with bounded bytes, line length, and result counts."""
    terms = (
        [query.strip().casefold()]
        if mode == "Exact phrase"
        else [x.strip().casefold() for x in query.split(",") if x.strip()]
    )
    if not terms or not terms[0]:
        return [], {}

    def matches(text: str) -> bool:
        folded = text.casefold()
        return (all if mode == "All keywords" else any)(t in folded for t in terms)

    root = Path(state.session_root).resolve()
    rows: list[dict] = []
    stats = {"files": 0, "bytes": 0, "skipped": 0, "limited": False, "long_lines": 0,
             "stop_reason": "complete"}

    def stop(reason: str) -> None:
        stats["limited"] = True
        stats["stop_reason"] = reason
    entries = sorted(
        state.file_index.values(),
        key=lambda e: (not e.name.lower().startswith("techsupport"), e.rel_path),
    )
    ctx_lines = max(0, min(20, int(context or 0)))

    for entry in entries:
        if path_filter.casefold() not in entry.rel_path.casefold():
            continue
        if scope == "Filename and path":
            if matches(entry.rel_path):
                rows.append({"File": entry.rel_path, "Line": 0, "Text": entry.name, "Context": ""})
            if len(rows) >= MAX_RESULTS:
                stop("result_limit")
                break
            continue

        try:
            path = Path(entry_path(entry)).resolve()
            if not path.is_relative_to(root) or not path.is_file():
                stats["skipped"] += 1
                continue
            with path.open("rb") as fh:
                sample = fh.read(8192)
                if b"\x00" in sample or (
                    sample and sum(b < 9 or 13 < b < 32 for b in sample) / len(sample) > 0.1
                ):
                    stats["skipped"] += 1
                    continue
                fh.seek(0)
                stats["files"] += 1
                before: deque[str] = deque(maxlen=ctx_lines)
                pending: list[tuple[dict, int]] = []
                line_no = 0
                while True:
                    remaining = MAX_BYTES - stats["bytes"]
                    if remaining <= 0:
                        stop("byte_limit")
                        break
                    raw = fh.readline(min(MAX_LINE, remaining))
                    if not raw:
                        break
                    stats["bytes"] += len(raw)
                    if len(raw) == remaining and not raw.endswith(b"\n") and fh.tell() < path.stat().st_size:
                        stop("byte_limit")
                        break
                    line_no += 1
                    if not raw.endswith(b"\n") and len(raw) == MAX_LINE:
                        stats["long_lines"] += 1
                        while raw and not raw.endswith(b"\n") and stats["bytes"] < MAX_BYTES:
                            raw = fh.readline(min(MAX_LINE, MAX_BYTES - stats["bytes"]))
                            stats["bytes"] += len(raw)
                        before.clear()
                        pending.clear()
                        continue
                    line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                    display = sanitize(line) if sanitize else line
                    excerpt = f"{line_no}: {display[:2000]}"
                    for record, end in pending:
                        record["Context"] += "\n" + excerpt
                    pending = [(record, end) for record, end in pending if line_no < end]
                    if len(rows) < MAX_RESULTS and (
                        matches(line) or (extra_match is not None and extra_match(entry.rel_path, line))
                    ):
                        fields = match_fields(entry.rel_path, line) if match_fields else {}
                        if fields is None:
                            before.append(excerpt)
                            continue
                        record = {
                            "File": entry.rel_path,
                            "Line": line_no,
                            "Text": display[:text_limit],
                            "Context": "\n".join([*before, excerpt]),
                            **fields,
                        }
                        rows.append(record)
                        if ctx_lines:
                            pending.append((record, line_no + ctx_lines))
                    before.append(excerpt)
                    if len(rows) >= MAX_RESULTS and not pending:
                        stop("result_limit")
                        break
        except OSError:
            stats["skipped"] += 1

        if stats["limited"] or len(rows) >= MAX_RESULTS:
            if not stats["limited"]:
                stop("result_limit")
            break

    return rows, stats
