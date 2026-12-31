"""Sanitize portable FortiGate CLI evidence without changing non-secret commands."""

import re

from .parser import ParserError, parse_fortigate_config
from .security.extraction import _classify_source_key, _normalize_source_key
from .tokenizer import TokenizerError

_ENC_TOKEN_RE = re.compile(r"^[A-Za-z0-9+/=]{16,}$")
_ENC_LINE_RE = re.compile(r"\bENC\s+[A-Za-z0-9+/=]{16,}")
_COMMAND_RE = re.compile(r"^[ \t]*(set|append)(?:[ \t]|$)", re.IGNORECASE)
_INDENT_RE = re.compile(r"[ \t]*")
_ACTION_KEYS = {
    "script", "http_url", "http_headers", "http_body", "email_body",
    "email_from", "email_to", "email_subject", "uri", "message",
    "aws_api_key", "alicloud_access_key_secret",
}


def _contains_fortios_enc(values: list[str]) -> bool:
    for idx in range(2, len(values) - 1):
        if values[idx] == "ENC" and _ENC_TOKEN_RE.match(values[idx + 1]):
            return True
    return any(_ENC_LINE_RE.search(item) for item in values[2:])


def _read_command(lines: list[str], start: int):
    """Use the native grammar to find the end of a possibly multiline command."""
    parts = []
    for end in range(start, len(lines)):
        parts.append(lines[end].rstrip("\r\n"))
        try:
            with parse_fortigate_config("config __redaction__\n" + "\n".join(parts) + "\nend\n") as tree:
                commands = tree.configs[0].commands if tree.configs else []
        except (ParserError, TokenizerError):
            continue
        if len(commands) == 1 and hasattr(commands[0], "operation"):
            return end, commands[0]
        break
    return len(lines) - 1, None


class FortiGateCollectedSourceSanitizer:
    vendor_id = "fortigate"

    def sanitize(self, source_text):
        lines = source_text.splitlines(keepends=True)
        config_stack: list[str] = []
        modified = False
        idx = 0
        while idx < len(lines):
            line = lines[idx]
            stripped = line.strip()
            if stripped.startswith("config "):
                config_stack.append(stripped[7:].strip())
            elif stripped == "end" and config_stack:
                config_stack.pop()
            match = _COMMAND_RE.match(line)
            if not match:
                idx += 1
                continue
            end, command = _read_command(lines, idx)
            if command is None:
                # An unrecognized command may contain an unterminated secret.
                op, key, sensitive = match.group(1), "[REDACTED]", True
            else:
                op, key = command.operation, command.key
                normalized = _normalize_source_key(key)
                action_payload = "system automation-action" in config_stack
                sensitive = (
                    _classify_source_key(normalized) == 2
                    or (action_payload and (
                        config_stack[-1] != "system automation-action"
                        or normalized in _ACTION_KEYS
                        or (config_stack[-1:] == ["http-headers"] and normalized in {"key", "value"})
                    ))
                    or _contains_fortios_enc([op, key, *command.values])
                )
            if sensitive:
                indent = _INDENT_RE.match(line).group()
                safe_key = key if re.fullmatch(r"[\w.-]+", key) else "[REDACTED]"
                lines[idx] = f'{indent}{op} {safe_key} "[REDACTED]"\n'
                for offset in range(idx + 1, end + 1):
                    lines[offset] = "\n"
                modified = True
            idx = end + 1
        return "".join(lines) if modified else source_text
