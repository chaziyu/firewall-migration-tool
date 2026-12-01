"""Conservative CLI-capture transcript cleanup for Juniper SRX configurations."""

from __future__ import annotations

import re

_ANSI_CSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_PAGER_TOKEN_RE = re.compile(r"---\(more(?:\s+\d+%)?\)---", re.IGNORECASE)
_STANDALONE_PAGER_RE = re.compile(r"^\s*---\(more(?:\s+\d+%)?\)---\s*$", re.IGNORECASE)
_LEADING_PAGER_RE = re.compile(r"^\s*---\(more(?:\s+\d+%)?\)---[ \t]*", re.IGNORECASE)
_CLUSTER_BANNER_RE = re.compile(
    r"^\s*\{(?:primary|secondary|master|backup)(?::node\d+|:\d+)?\}(?:\s*\[edit\])?\s*$",
    re.IGNORECASE,
)
_ROOT_EDIT_BANNER_RE = re.compile(r"^\s*\[edit\]\s*$", re.IGNORECASE)
_JUNOS_PROMPT_RE = re.compile(
    r"^[A-Za-z0-9_.-]+@[A-Za-z0-9_.-]+[>#][ \t]*"
    r"(?:(?:show(?:\s+configuration\b.*|\s*\|\s*(?:display\s+set|no-more)\b.*|\s*$)"
    r"|(?:set\s+cli\s+screen-length|configure|edit|exit|quit)\b.*))?$",
    re.IGNORECASE,
)
_CR_ONLY_RE = re.compile(r"\r(?!\n)")


def _apply_backspaces(line: str) -> str:
    if "\x08" not in line:
        return line
    chars: list[str] = []
    for ch in line:
        if ch == "\x08":
            if chars:
                chars.pop()
        else:
            chars.append(ch)
    return "".join(chars)


def _clean_line_controls(line: str) -> str:
    line = _ANSI_CSI_RE.sub("", line)
    line = _apply_backspaces(line)

    if "\r" in line:
        segments = line.split("\r")
        kept = [
            seg for seg in segments
            if seg.strip() and not _STANDALONE_PAGER_RE.match(seg)
        ]
        if not kept:
            return ""
        line = kept[-1]

    if _STANDALONE_PAGER_RE.match(line):
        return ""

    if _LEADING_PAGER_RE.match(line):
        line = _LEADING_PAGER_RE.sub("", line, count=1)
        if not line.strip():
            return ""

    return line


def _needs_cleaning(text: str) -> bool:
    if "\x1b" in text or "\x08" in text or _CR_ONLY_RE.search(text):
        return True
    if _PAGER_TOKEN_RE.search(text):
        return True
    for raw_line in text.splitlines():
        line = raw_line.rstrip("\r")
        if _CLUSTER_BANNER_RE.match(line) or _ROOT_EDIT_BANNER_RE.match(line):
            return True
        if not line[:1].isspace() and _JUNOS_PROMPT_RE.match(line):
            return True
    return False


def clean_junos_transcript(text: str) -> str:
    """Strip terminal prompts, HA cluster banners, and pager artifacts from Junos captures.

    Preserves 1-to-1 line numbers by blanking removed standalone transcript lines
    and returns clean Junos configurations unchanged.
    """
    if not text or not _needs_cleaning(text):
        return text

    trailing_newline = text.endswith(("\n", "\r"))
    normalized = text.replace("\r\n", "\n")
    raw_lines = normalized.split("\n")[:-1] if normalized.endswith("\n") else normalized.split("\n")
    out_lines: list[str] = []

    for raw_line in raw_lines:
        line = _clean_line_controls(raw_line)
        if line and (
            _CLUSTER_BANNER_RE.match(line)
            or _ROOT_EDIT_BANNER_RE.match(line)
            or (not line[:1].isspace() and _JUNOS_PROMPT_RE.match(line))
        ):
            line = ""
        out_lines.append(line)

    result = "\n".join(out_lines)
    if trailing_newline and out_lines:
        result += "\n"
    return result
