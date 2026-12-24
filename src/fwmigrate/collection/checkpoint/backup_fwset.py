"""Iterative, bounded parser for Check Point FWSET parenthesized object definitions."""

from __future__ import annotations

from typing import Any

from .backup_kernels import NATIVE

_SENSITIVE_FWSET_KEYS = frozenset({
    "password",
    "passwd",
    "private_key",
    "passphrase",
    "read_community",
    "write_community",
    "shared_secret",
    "secret",
    "auth_password",
    "priv_password",
    "sic_otp",
    "api_key",
    "token",
})


class FWSETParseError(ValueError):
    """Raised when an FWSET payload exceeds bounds or has invalid nesting."""


def _is_sensitive_key(key: str) -> bool:
    norm = key.strip().lower().replace("-", "_")
    return norm in _SENSITIVE_FWSET_KEYS or any(
        tok in norm for tok in ("password", "passwd", "private_key", "passphrase", "secret")
    )


def _decode_quoted(text: str, pos: int, n: int) -> tuple[str, int]:
    """Read a double-quoted FWSET string starting after the opening quote."""
    out: list[str] = []
    while pos < n:
        ch = text[pos]
        pos += 1
        if ch == '"':
            return "".join(out), pos
        if ch == "\\":
            if pos >= n:
                raise FWSETParseError("Unterminated escape in FWSET quoted string.")
            esc = text[pos]
            pos += 1
            if esc == "n":
                out.append("\n")
            elif esc == "t":
                out.append("\t")
            elif esc == "r":
                out.append("\r")
            else:
                out.append(esc)
        else:
            out.append(ch)
    raise FWSETParseError("Unterminated FWSET quoted string.")


def _python_tokens(text: str, limit: int):
    """Streaming fallback with the original character-based token boundaries."""
    n = len(text)
    pos = count = 0
    delimiters = ' \t\r\n()"'
    while pos < n:
        while pos < n and text[pos] in " \t\r\n":
            pos += 1
        if pos == n:
            break
        count += 1
        if count > limit:
            raise FWSETParseError("FWSET exceeds the token limit.")
        ch = text[pos]
        if ch in "()":
            pos += 1
            yield (0 if ch == ")" else 3), None
        elif ch == ":":
            start = pos = pos + 1
            while pos < n and text[pos] not in delimiters:
                pos += 1
            key = text[start:pos]
            while pos < n and text[pos] in " \t\r\n":
                pos += 1
            if pos < n and text[pos] == "(":
                pos += 1
                yield 1, key
            else:
                yield 2, key
        elif ch == '"':
            value, pos = _decode_quoted(text, pos + 1, n)
            yield 4, value
        else:
            start = pos
            while pos < n and text[pos] not in delimiters:
                pos += 1
            yield 5, text[start:pos]


def _tokens(text: str, limit: int):
    # Large or non-ASCII records use the streaming fallback to bound transient
    # token allocation and preserve Unicode behavior exactly.
    if NATIVE is None or not text.isascii() or len(text) > 128 * 1024 or not 0 <= limit <= 200_000:
        return _python_tokens(text, limit)
    try:
        return NATIVE.fwset_tokens(text, limit)
    except ValueError as exc:
        raise FWSETParseError(str(exc)) from exc


def _collapse_frame(frame: dict[str, Any]) -> Any:
    """Convert a parsed parenthesized frame into a Python dict, list, scalar, or None."""
    items: list[Any] = frame["items"]
    attrs: dict[str, Any] = frame["attrs"]
    tag: str | None = frame["tag"]

    if not attrs and not items:
        return tag if tag is not None else None

    if not attrs:
        if tag is not None:
            return {"_type": tag, "_items": items} if items else tag
        return items[0] if len(items) == 1 else items

    result: dict[str, Any] = {}
    if tag is not None:
        result["_type"] = tag
    result.update(attrs)
    if items:
        result["_items"] = items
    return result


def _add_attr(attrs: dict[str, Any], repeated: set[str], key: str, value: Any) -> None:
    if key in attrs:
        existing = attrs[key]
        if key in repeated:
            existing.append(value)
        else:
            attrs[key] = [existing, value]
            repeated.add(key)
    else:
        attrs[key] = value


def parse_fwset(
    text: str,
    *,
    max_depth: int = 64,
    max_nodes: int = 50_000,
) -> Any:
    """Parse a Check Point FWSET string into nested dicts/lists/scalars.

    Uses an explicit stack (no recursion) and enforces depth and node bounds.
    Sensitive keys (passwords, private keys, passphrases, communities) are redacted.
    """
    if not text:
        return None
    if len(text) > 1024**2 or (not text.isascii() and len(text.encode("utf-8")) > 1024**2):
        raise FWSETParseError("FWSET exceeds the record size limit.")
    # Root frame collects top-level named pairs or a single unnamed block.
    stack: list[dict[str, Any]] = [{"key": None, "tag": None, "attrs": {}, "items": [], "repeated": set()}]
    nodes = 1
    sensitive_keys: dict[str, bool] = {}

    def sensitive(key: str) -> bool:
        if key not in sensitive_keys:
            sensitive_keys[key] = _is_sensitive_key(key)
        return sensitive_keys[key]

    for kind, token in _tokens(text, max_nodes * 4):
        if kind == 0:
            if len(stack) == 1:
                raise FWSETParseError("Unexpected closing parenthesis in FWSET.")
            frame = stack.pop()
            value = _collapse_frame(frame)
            parent = stack[-1]
            key = frame["key"]
            if key is None or key == "":
                parent["items"].append(value)
            elif sensitive(key):
                _add_attr(parent["attrs"], parent["repeated"], key, "[REDACTED]" if value is not None else None)
            else:
                _add_attr(parent["attrs"], parent["repeated"], key, value)
        elif kind == 1 or kind == 3:
            nodes += 1
            if len(stack) >= max_depth or nodes > max_nodes:
                raise FWSETParseError("FWSET exceeds maximum depth or node limit.")
            stack.append({"key": token, "tag": None, "attrs": {}, "items": [], "repeated": set()})
        elif kind == 2:
            if not sensitive(token):
                _add_attr(stack[-1]["attrs"], stack[-1]["repeated"], token, True)
        elif kind == 4:
            stack[-1]["items"].append(token)
        else:
            cur = stack[-1]
            if cur["tag"] is None and not cur["attrs"] and not cur["items"]:
                cur["tag"] = token
            else:
                if cur["tag"] is not None:
                    cur["items"].append(cur["tag"])
                    cur["tag"] = None
                cur["items"].append(token)

    if len(stack) != 1:
        raise FWSETParseError("Unclosed parenthesis in FWSET.")

    root = stack[0]
    if root["attrs"] and not root["items"]:
        return root["attrs"]
    if len(root["items"]) == 1 and not root["attrs"]:
        return root["items"][0]
    return _collapse_frame(root)
