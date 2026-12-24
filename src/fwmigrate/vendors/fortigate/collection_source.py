"""Sanitize portable FortiGate CLI evidence without changing non-secret commands."""
import re

from .tokenizer import FortiGateTokenizer
from .security.extraction import _classify_source_key, _normalize_source_key


_ENC_TOKEN_RE = re.compile(r"^[A-Za-z0-9+/=]{16,}$")
_ENC_LINE_RE = re.compile(r"\bENC\s+[A-Za-z0-9+/=]{16,}")
_CMD_KEY_RE = re.compile(r"^[ \t]*(set|append)[ \t]+(\S+)", re.IGNORECASE)
_INDENT_RE = re.compile(r"[^\S\n]*")


def _contains_fortios_enc(values: list[str]) -> bool:
    for idx in range(2, len(values) - 1):
        if values[idx] == "ENC" and _ENC_TOKEN_RE.match(values[idx + 1]):
            return True
    return any(_ENC_LINE_RE.search(item) for item in values[2:])


def _command_op_and_key(values: list[str]) -> tuple[str | None, str | None]:
    if not values:
        return None, None
    first = values[0]
    if len(values) > 1 and first.lower() in {"set", "append"}:
        return first, values[1]
    match = _CMD_KEY_RE.match(first)
    if match:
        return match.group(1), match.group(2)
    return None, None


class FortiGateCollectedSourceSanitizer:
    vendor_id = 'fortigate'

    def sanitize(self, source_text):
        lines = source_text.splitlines(keepends=True)
        modified = False
        logical_lines: list[str] = []
        start_idx = 0
        quote: str | None = None
        escaped = False
        scan_state = FortiGateTokenizer._scan_lexical_state
        split_command = FortiGateTokenizer._split_command
        split_simple = FortiGateTokenizer._split_simple_quoted_command
        classify = _classify_source_key
        normalize_key = _normalize_source_key
        config_stack: list[str] = []

        def redact_span(start: int, end_inclusive: int, op: str, key: str) -> None:
            nonlocal modified
            modified = True
            indent = _INDENT_RE.match(lines[start]).group(0)
            lines[start] = f'{indent}{op} {key} "[REDACTED]"\n'
            for offset in range(start + 1, end_inclusive + 1):
                lines[offset] = "\n"

        for idx, raw_line in enumerate(lines):
            physical_line = raw_line[:-1] if raw_line.endswith("\n") else raw_line
            if physical_line.endswith("\r"):
                physical_line = physical_line[:-1]
            stripped_line = physical_line.strip()
            if stripped_line.startswith("config "):
                config_stack.append(stripped_line[7:].strip())
            elif stripped_line == "end" and config_stack:
                config_stack.pop()
            action_payload = "system automation-action" in config_stack

            def sensitive(op, key, parts):
                return classify(normalize_key(key)) == 2 or (
                    action_payload and (config_stack[-1] != "system automation-action" or normalize_key(key) in {"script", "http_url", "http_headers", "http_body", "email_body", "email_from", "email_to", "email_subject", "uri", "message", "aws_api_key", "alicloud_access_key_secret"}
                                        or (config_stack[-1:] == ["http-headers"] and normalize_key(key) in {"key", "value"}))
                ) or ("ENC" in physical_line and _contains_fortios_enc(parts))

            if not logical_lines:
                stripped = physical_line.strip()
                if not stripped or stripped[0] == "#":
                    continue
                if '"' not in physical_line and "'" not in physical_line and "\\" not in physical_line:
                    low4 = stripped[:4].lower()
                    if low4 in ("set ", "set\t") or stripped[:7].lower() in ("append ", "append\t"):
                        parts = stripped.split()
                        if len(parts) > 1:
                            op, key = parts[0], parts[1]
                            if sensitive(op, key, parts):
                                redact_span(idx, idx, op, key)
                    continue

                parts = split_simple(physical_line)
                if parts is not None:
                    op, key = _command_op_and_key(parts)
                    if key is not None and (
                        sensitive(op, key, parts)
                    ):
                        redact_span(idx, idx, op, key)
                    continue
                start_idx = idx

            logical_lines.append(physical_line)
            quote, escaped = scan_state(
                physical_line + ("\n" if raw_line.endswith("\n") else ""),
                quote=quote,
                escaped=escaped,
            )
            if quote is not None or escaped:
                continue

            logical_command = "\n".join(logical_lines)
            logical_lines.clear()
            try:
                values = split_command(logical_command)
            except ValueError:
                values = [logical_command]
            op, key = _command_op_and_key(values)
            if key is not None and (
                sensitive(op, key, values)
            ):
                redact_span(start_idx, idx, op, key)
            quote = None
            escaped = False

        if logical_lines:
            logical_command = "\n".join(logical_lines)
            op, key = _command_op_and_key([logical_command])
            if key is not None and (
                sensitive(op, key, [logical_command])
            ):
                redact_span(start_idx, len(lines) - 1, op, key)

        return "".join(lines) if modified else source_text
