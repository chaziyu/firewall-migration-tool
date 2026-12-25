"""Discover named operational commands in bounded techsupport captures."""

from pathlib import Path
import re

from fwmigrate.tsf.archive_storage import entry_path

from fwmigrate.tsf.cli_snapshots import COMMANDS
from fwmigrate.tsf.health import MAX_FILE, MAX_TOTAL

_COMMANDS = set(COMMANDS) | {
    "show log globalprotect", "show log system", "show log config",
    "show high-availability all", "show high-availability state-synchronization",
    "show system resources", "show system disk-space", "show system info",
}
_PROMPT = re.compile(r"^\s*>\s+(.+?)\s*$")
_SEPARATOR = re.compile(r"^[\s=\-]+$")
_ERROR = re.compile(r"^(?:invalid syntax|unknown command|invalid command|error:)\b", re.I)
_MAX_LINE = 65536


def inspect_captures(index):
    """Return command locations and scan limitations without retaining output."""
    cached = getattr(index, "_tsf_source_captures", None)
    if cached is not None:
        return cached
    root = Path(index.session_root).resolve()
    captures, scanned, skipped, consumed = [], 0, 0, 0
    for entry in sorted(index.file_index.values(), key=lambda item: item.rel_path):
        if not entry.name.lower().startswith("techsupport"):
            continue
        try:
            path = Path(entry_path(entry)).resolve()
            if not path.is_relative_to(root) or not path.is_file():
                skipped += 1
                continue
            size = path.stat().st_size
            if size > MAX_FILE or consumed + size > MAX_TOTAL or scanned >= 100:
                skipped += 1
                continue
            with path.open("rb") as stream:
                if b"\x00" in stream.read(4096):
                    skipped += 1
                    continue
                stream.seek(0)
                consumed += size
                current, number = None, 0
                while raw := stream.readline(_MAX_LINE + 1):
                    number += 1
                    if len(raw) > _MAX_LINE:
                        while raw and not raw.endswith(b"\n"):
                            raw = stream.readline(_MAX_LINE + 1)
                        current = None
                        continue
                    line = raw.decode("utf-8", "replace").strip()
                    prompt = _PROMPT.match(line)
                    if prompt:
                        command = " ".join(prompt[1].lower().split())
                        current = None
                        if command in _COMMANDS:
                            current = {"command": command, "path": entry.rel_path, "line": number,
                                       "status": "Partial"}
                            if sum(c["command"] == command for c in captures) < 20:
                                captures.append(current)
                        continue
                    if current and line and not _SEPARATOR.fullmatch(line):
                        current["status"] = "Unsupported format" if _ERROR.match(line) else "CLI capture"
                        current = None
            scanned += 1
        except OSError:
            skipped += 1
    result = {"captures": captures, "scanned": scanned, "skipped": skipped}
    index._tsf_source_captures = result
    return result
