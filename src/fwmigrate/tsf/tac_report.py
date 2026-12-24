"""Build a bounded, source-referenced offline TAC report."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime
from pathlib import Path
import re

from fwmigrate.tsf.archive_storage import entry_path

from fwmigrate.application.errors import AccessDeniedError, ValidationError
from fwmigrate.sanitization.secret_redaction import sanitize_raw_text
from fwmigrate.tsf.diagnostic_findings import findings
from fwmigrate.tsf.readable_logs import normalize, redact
from fwmigrate.tsf.cli_logs import cli_kind, cli_timestamp, read_cli_header
from fwmigrate.tsf.evidence_checkpoints import EvidenceCheckpoint, evidence_checkpoints
from fwmigrate.tsf.process_clock import process_clock
from fwmigrate.tsf.source_catalog import build_source_catalog, source_category

MAX_EVIDENCE = 200
MAX_RANGE = 20
MAX_LINE_BYTES = 65536
MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_SCAN_BYTES = 256 * 1024 * 1024
MAX_SCAN_LINES = 2_000_000
MAX_EXCERPT = 12000
MAX_REPORT_EXCERPTS = 512000
MAX_VERIFY_FILE = 1024 * 1024 * 1024
_SECRET = re.compile(
    r"(?i)(?:password|passwd|passphrase|phash|private[ _-]?key|pre[ _-]?shared[ _-]?key|"
    r"shared[ _-]?secret|auth(?:entication|orization)?[ _-]?key|api[ _-]?key|"
    r"access[ _-]?token|refresh[ _-]?token|credential|secret|token|authorization|cookie|community|psk|\bkey\b)"
)
_XML_OPEN = re.compile(r"<([A-Za-z_][\w.-]*)(?:\s[^<>]*)?>")
_PEM_START = re.compile(r"-----BEGIN [^-]*(?:PRIVATE KEY|PASSWORD)[^-]*-----", re.I)
_PEM_END = re.compile(r"-----END [^-]*-----", re.I)
_OPAQUE = re.compile(r"\b(?:[A-Fa-f0-9]{32,}|eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)\b")
_DEVICE = re.compile(r"^(hostname|model|sw-version|serial(?:-number)?)\s*:\s*([A-Za-z0-9._:-]{1,128})\s*$", re.I)


def _source_path(index, name):
    entry = index.file_index.get(name)
    if entry is None or not entry.is_text:
        raise ValidationError("Select an indexed text source.")
    try:
        path = Path(entry_path(entry)).resolve()
    except OSError as exc:
        raise ValidationError('Indexed TSF file could not be read safely.') from exc
    if getattr(index, "cancelled", False) or not path.is_relative_to(Path(index.session_root).resolve()):
        raise AccessDeniedError("Source is outside the active TSF session.")
    if not path.is_file():
        raise ValidationError("The selected source is unavailable.")
    return path


class _LineMask:
    """Suppress credential-bearing lines and multiline credential blocks."""

    def __init__(self):
        self.until = ""

    def apply(self, line, output=True):
        if self.until:
            if self.until == "UNBOUNDED":
                return "[REDACTED]"
            if ((self.until == "PEM" and _PEM_END.search(line))
                    or (self.until != "PEM" and self.until in line)):
                self.until = ""
            return "[REDACTED]"
        if (not output and "<" not in line and "-----BEGIN" not in line.upper()
                and '"' not in line and "'" not in line and not line.endswith((":", "="))):
            return ""
        if _PEM_START.search(line):
            if not _PEM_END.search(line):
                self.until = "PEM"
            return "[REDACTED]"
        if "<" in line:
            for match in _XML_OPEN.finditer(line):
                tag = match[1]
                if (not match[0].endswith("/>") and _SECRET.search(match[0])
                        and f"</{tag}>" not in line[match.end():]):
                    self.until = f"</{tag}>" if len(tag) <= 128 else "UNBOUNDED"
                    return "[REDACTED]"
        if _SECRET.search(line) or _OPAQUE.search(line):
            # Split JSON values cannot be safely bounded from a single line.
            if re.search(r"""[:=]\s*["']?\s*$""", line) or re.search(r"""[:=]\s*["'][^"']*$""", line):
                self.until = "UNBOUNDED"
            return "[REDACTED]"
        return redact(sanitize_raw_text(line)).rstrip("\r\n") if output else ""


def _text(value, limit=8000):
    if not isinstance(value, str) or len(value) > limit:
        raise ValidationError("Report text exceeds its limit.")
    mask = _LineMask()
    return "\n".join(mask.apply(line) for line in value.splitlines()).strip()


def _period(value):
    if not value:
        return ""
    if not isinstance(value, str) or len(value) > 32:
        raise ValidationError("Enter a source-local investigation time.")
    try:
        stamp = datetime.fromisoformat(value)
    except ValueError as exc:
        raise ValidationError("Enter a source-local investigation time.") from exc
    if stamp.tzinfo is not None:
        raise ValidationError("Investigation times must use source-local time without a timezone.")
    return stamp.isoformat(sep=" ", timespec="seconds")


def _references(index, selected):
    if not isinstance(selected, list) or len(selected) > MAX_EVIDENCE:
        raise ValidationError("Select at most 200 evidence excerpts.")
    refs, seen = [], set()
    for item in selected:
        if not isinstance(item, dict):
            raise ValidationError("Invalid evidence reference.")
        name, start, end = item.get("file"), item.get("line"), item.get("end_line")
        end = start if end is None else end
        if (not isinstance(name, str) or len(name) > 4096 or type(start) is not int or type(end) is not int
                or start < 1 or end < start or end > 10_000_000):
            raise ValidationError("Invalid evidence line range.")
        _source_path(index, name)
        key = (name, start, end)
        if key not in seen:
            seen.add(key)
            refs.append({"file": name, "line": start, "end": end, "last": min(end, start + MAX_RANGE - 1),
                         "parts": [], "time": "", "limited": end >= start + MAX_RANGE})
    return refs


def _collect(index, refs):
    """Verify selected lines from server-owned checkpoints, retaining mask state."""
    grouped = defaultdict(list)
    for ref in refs:
        grouped[ref["file"]].append(ref)
    total_bytes = total_lines = 0
    cache = evidence_checkpoints(index)
    with cache.lock:
        for name, group in grouped.items():
            file_bytes = 0
            try:
                path = _source_path(index, name)
                source = cache.source(name, path.stat())
                with path.open("rb") as stream:
                    kind = cli_kind(name)
                    header, _ = read_cli_header(stream, kind, MAX_LINE_BYTES) if kind else (None, b"")
                    for ref in sorted(group, key=lambda item: item["line"]):
                        ref.update(verified=0, pending=False, note="")
                        point = source.nearest(ref["line"])
                        number, offset = point.line, point.offset
                        mask = _LineMask()
                        mask.until = point.mask
                        stream.seek(offset)
                        while number <= ref["last"]:
                            if source.end is not None and number >= source.end:
                                ref["note"] = "Requested lines extend beyond the file."
                                break
                            if source.blocked is not None and number >= source.blocked:
                                ref["note"] = "An oversized line prevented further verification."
                                break
                            if offset >= MAX_VERIFY_FILE:
                                ref["note"] = "The source verification limit was reached."
                                break
                            remaining = min(MAX_FILE_BYTES - file_bytes, MAX_SCAN_BYTES - total_bytes,
                                            MAX_VERIFY_FILE - offset)
                            if remaining <= 0 or total_lines >= MAX_SCAN_LINES:
                                ref.update(pending=True, note="Verification can continue from a safe checkpoint.")
                                break
                            if number == ref["line"]:
                                source.remember(EvidenceCheckpoint(number, offset, mask.until))
                            raw = stream.readline(min(MAX_LINE_BYTES + 1, remaining + 1))
                            if not raw:
                                source.end = number
                                ref["note"] = "Requested lines extend beyond the file."
                                break
                            if len(raw) > MAX_LINE_BYTES:
                                source.blocked = number
                                ref["note"] = "An oversized line prevented further verification."
                                break
                            if len(raw) > remaining or (not raw.endswith(b"\n") and len(raw) == remaining):
                                ref.update(pending=True, note="Verification can continue from a safe checkpoint.")
                                break
                            file_bytes += len(raw)
                            total_bytes += len(raw)
                            total_lines += 1
                            line = raw.decode("utf-8", "replace").rstrip("\r\n")
                            selected = number >= ref["line"]
                            safe = mask.apply(line, output=selected)
                            if selected:
                                ref["parts"].append((number, safe[:MAX_EXCERPT + 1]))
                                ref["verified"] += 1
                                if number == ref["line"]:
                                    stamp, _ = process_clock(name, line)
                                    ref["time"] = (cli_timestamp(line) if header else stamp) or (
                                        normalize(line, number, name)["Timestamp"] if re.match(
                                            r"^\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d\b", line) else "")
                            number += 1
                            offset += len(raw)
                            if number % 4096 == 0 or offset - point.offset >= 1024 * 1024:
                                point = EvidenceCheckpoint(number, offset, mask.until)
                                source.remember(point)
                        source.remember(EvidenceCheckpoint(number, offset, mask.until))
            except OSError:
                for ref in group:
                    ref.setdefault("verified", 0)
                    ref.setdefault("pending", False)
                    ref["note"] = "Source could not be read."
    return total_bytes, total_lines


def preflight_tac_evidence(index, selected):
    refs = _references(index, selected)
    scanned, lines = _collect(index, refs)
    counts = {"verified": 0, "partial": 0, "unavailable": 0, "pending": 0}
    for ref in refs:
        if ref.get("pending"):
            status = "pending"
        elif ref.get("verified", 0) == ref["end"] - ref["line"] + 1:
            status = "verified"
        elif ref.get("verified", 0):
            status = "partial"
        else:
            status = "unavailable"
        counts[status] += 1
    return {"success": True, "counts": counts, "bytes": scanned, "lines": lines,
            "complete": counts["pending"] == 0}


def _device_info(index):
    values = defaultdict(set)
    count = 0
    for entry in sorted(index.file_index.values(), key=lambda e: e.rel_path):
        name = entry.name.lower()
        standalone = name in ("show_system_info.txt", "show-system-info.txt")
        if not standalone and not name.startswith("techsupport"):
            continue
        if count >= 20:
            break
        count += 1
        command = "show system info" if standalone else ""
        try:
            path = _source_path(index, entry.rel_path)
            with path.open("rb") as stream:
                consumed = 0
                for number in range(1, 10001):
                    raw = stream.readline(MAX_LINE_BYTES + 1)
                    consumed += len(raw)
                    if not raw or len(raw) > MAX_LINE_BYTES or consumed > 1024 * 1024:
                        break
                    line = raw.decode("utf-8", "replace").strip()
                    if line.startswith("> "):
                        command = " ".join(line[2:].lower().split())
                    match = _DEVICE.fullmatch(line) if command == "show system info" else None
                    if match:
                        key, value = match[1].lower(), match[2]
                        if key.startswith("serial"):
                            key, value = "serial", "… " + value[-4:]
                        values[key].add((value, entry.rel_path, number))
        except (OSError, ValidationError, AccessDeniedError):
            continue
    return values


def _row(item, value="", source="", lines="", time=""):
    return {"Item": item, "Value": value, "Source": source, "Lines": str(lines), "Source time": time}


def build_tac_sections(index, payload, archive_info):
    if not isinstance(payload, dict):
        raise ValidationError("Invalid report request.")
    description = _text(payload.get("description", ""))
    authored = _text(payload.get("findings", ""))
    steps = _text(payload.get("steps", ""))
    start, end = _period(payload.get("start")), _period(payload.get("end"))
    if start and end and start > end:
        raise ValidationError("The investigation end must follow its start.")
    refs = _references(index, payload.get("evidence", []))
    scanned, lines = _collect(index, refs)
    if any(ref.get("pending") for ref in refs):
        raise ValidationError("Evidence verification is incomplete. Run preflight again before exporting.")
    sections = []

    def section(title, rows):
        sections.append({"title": title, "rows": rows or [_row("Status", "Not supplied or unavailable.")]})

    device = [_row("Archive", _text(str(archive_info.get("filename") or "Unavailable"), 255)),
              _row("Indexed files", str(len(index.file_index))),
              _row("Skipped archive entries", str(archive_info.get("skipped_count", "Unknown")))]
    for key, observations in sorted(_device_info(index).items()):
        distinct = {value for value, _, _ in observations}
        for value, source, number in sorted(observations)[:10]:
            device.append(_row(key, _text(value, 128) if len(distinct) == 1 else "Multiple values observed",
                               _text(source, 4096), number))
    section("Device and archive", device)
    section("Incident description", [_row("Engineer assessment", description)] if description else [])
    section("Investigation period", [_row("Start", start or "Unspecified"), _row("End", end or "Unspecified"),
                                      _row("Clock", "Source-local times. Timezones are unverified.")])
    observations, timeline, excerpts, limits = [], [], [], []
    if authored:
        observations.append(_row("Engineer finding", authored))
    remaining = MAX_REPORT_EXCERPTS
    for ref in refs:
        name = _text(ref["file"], 4096)
        actual = [number for number, _ in ref["parts"]]
        span = f'{ref["line"]}-{actual[-1]}' if actual and actual[-1] != ref["line"] else str(ref["line"])
        text = "\n".join(value for _, value in ref["parts"])
        allowed = min(MAX_EXCERPT, remaining)
        if len(text) > allowed:
            text = text[:allowed] + "\n[Excerpt truncated]"
            limits.append(_row("Excerpt truncated", "Per-excerpt or report character limit reached.", name, span))
        remaining = max(0, remaining - min(len(text), allowed))
        if ref["limited"] or ref["note"]:
            limits.append(_row("Partial evidence", ref["note"] or "Range limited to 20 lines.", name, span))
        if not actual:
            continue
        stamp = ref["time"]
        excerpts.append(_row(source_category(ref["file"]), text, name, span, stamp or "Unknown"))
        timeline.append(_row(source_category(ref["file"]), "Selected observation", name, span, stamp or "Unknown"))
        normalized = normalize(ref["parts"][0][1], ref["line"], ref["file"])
        for finding in findings([normalized]):
            observations.append(_row(finding["Observation"], "Pattern observed in selected evidence.",
                                     name, span, stamp or "Unknown"))
    timeline.sort(key=lambda row: (row["Source time"] == "Unknown", row["Source time"], row["Source"], row["Lines"]))
    section("Findings and observations", observations)
    section("Incident timeline", timeline)
    section("Selected evidence", excerpts)
    limits.extend([
        _row("Coverage", "Only selected lines were verified. No complete archive scan or root-cause determination is implied."),
        _row("Verification scan", f"{scanned} bytes and {lines} lines inspected in this request. Limits are 64 MiB per file, 256 MiB total and 2,000,000 lines per request. Verified checkpoints allow continuation up to 1 GiB per file."),
        _row("Masking", "Credential masking is best effort. Network addresses and user identifiers may remain. Review before sharing."),
    ])
    for group in build_source_catalog(index):
        if group["missing"]:
            limits.append(_row(group["category"], "Expected names not found: " + ", ".join(group["missing"])))
        if group["omitted"]:
            limits.append(_row(group["category"], f'{group["omitted"]} catalog entries omitted.'))
    section("Missing evidence and limits", limits)
    section("Suggested verification", [_row("Engineer steps", steps)] if steps else [
        _row("Verification", "Review the referenced lines and collect missing sources for the incident period."),
        _row("Verification", "Confirm observations against current device telemetry before making changes."),
    ])
    return sections


def text_report(sections, title="Firewall TAC Investigation Report"):
    lines = [title, ""]
    for section in sections:
        lines.extend([section["title"], "-" * len(section["title"])])
        for row in section["rows"]:
            lines.append(" | ".join(f"{key}: {value}" for key, value in row.items() if value))
        lines.append("")
    return "\n".join(lines).encode("utf-8")
