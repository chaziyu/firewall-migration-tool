"""Conservative CLI-capture transcript cleanup for Cisco ASA configurations."""

from __future__ import annotations

import re

_ANSI_CSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_PAGER_TOKEN_RE = re.compile(r"(?:<---\s*More\s*--->|--\s*More\s*--)", re.IGNORECASE)
_STANDALONE_PAGER_RE = re.compile(r"^\s*(?:<---\s*More\s*--->|--\s*More\s*--)\s*$", re.IGNORECASE)
_LEADING_PAGER_RE = re.compile(r"^\s*(?:<---\s*More\s*--->|--\s*More\s*--)")
_EXEC_PROMPT_RE = re.compile(
    r"^(?P<prompt>[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*[>#])[ \t]*(?P<cmd>.*)$"
)
_STRIPPABLE_EXEC_CMD_RE = re.compile(
    r"^(?:sh(?:ow)?\s+(?:running-config|run(?:ning)?|config|startup-config|tech-support)"
    r"|more\s+system:running-config"
    r"|terminal\s+pager\b"
    r"|enable\b).*$",
    re.IGNORECASE,
)
_CHANGETO_CMD_RE = re.compile(
    r"^changeto\s+(?:system|admin|context\s+\S+)\s*$",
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


def _clean_pager_and_cr(line: str) -> tuple[str, bool]:
    """Resolve terminal CR/backspace overwrites and pager tokens on one line.

    Returns ``(cleaned_line, dropped)`` where ``dropped=True`` signals a
    standalone pager line that should be removed rather than turned into a
    blank line (so indented blocks stay contiguous).
    """
    line = _ANSI_CSI_RE.sub("", line)
    line = _apply_backspaces(line)

    if "\r" in line:
        segments = line.split("\r")
        kept = [
            seg for seg in segments
            if seg.strip() and not _STANDALONE_PAGER_RE.match(seg)
        ]
        if not kept:
            has_pager = any(_STANDALONE_PAGER_RE.match(seg) for seg in segments)
            return ("", has_pager)
        line = kept[-1]

    if _STANDALONE_PAGER_RE.match(line):
        return ("", True)

    if _LEADING_PAGER_RE.match(line):
        stripped = _LEADING_PAGER_RE.sub("", line, count=1)
        if not stripped.strip():
            return ("", True)
        line = stripped

    return (line, False)


def _needs_cleaning(text: str) -> bool:
    if "\x1b" in text or "\x08" in text or _CR_ONLY_RE.search(text):
        return True
    if _PAGER_TOKEN_RE.search(text):
        return True
    for raw_line in text.splitlines():
        if raw_line[:1].isspace():
            continue
        match = _EXEC_PROMPT_RE.match(raw_line.rstrip("\r"))
        if not match:
            continue
        cmd = match.group("cmd").strip()
        if not cmd or _CHANGETO_CMD_RE.match(cmd) or _STRIPPABLE_EXEC_CMD_RE.match(cmd):
            return True
    return False


def clean_cisco_asa_transcript(text: str) -> str:
    """Strip terminal prompts, ANSI escapes, and pager artifacts from ASA captures.

    Clean configuration inputs are returned unchanged.
    """
    if not text or not _needs_cleaning(text):
        return text

    trailing_newline = text.endswith(("\n", "\r"))
    normalized = text.replace("\r\n", "\n")
    out_lines: list[str] = []

    for raw_line in normalized.split("\n")[:-1] if normalized.endswith("\n") else normalized.split("\n"):
        line, dropped = _clean_pager_and_cr(raw_line)
        if dropped:
            continue

        if line and not line[:1].isspace():
            match = _EXEC_PROMPT_RE.match(line)
            if match:
                cmd = match.group("cmd").strip()
                if _CHANGETO_CMD_RE.match(cmd):
                    line = cmd
                elif not cmd or _STRIPPABLE_EXEC_CMD_RE.match(cmd):
                    line = ""

        out_lines.append(line)

    result = "\n".join(out_lines)
    if trailing_newline and out_lines:
        result += "\n"
    return result
