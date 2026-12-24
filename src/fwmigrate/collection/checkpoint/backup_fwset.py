"""Iterative, bounded parser for Check Point FWSET parenthesized object definitions."""

from __future__ import annotations

import re
from typing import Any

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


_WS = re.compile(r"[ \t\r\n]*")
_TOKEN = re.compile(r'[^ \t\r\n()"]*')


def _skip_ws(text: str, pos: int, n: int) -> int:
    return _WS.match(text, pos, n).end()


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
    n = len(text)
    pos = _skip_ws(text, 0, n)
    if pos >= n:
        return None

    # Root frame collects top-level :key (...) pairs or a single (...) block.
    stack: list[dict[str, Any]] = [{"key": None, "tag": None, "attrs": {}, "items": [], "repeated": set()}]
    nodes = 1
    tokens = 0
    sensitive_keys: dict[str, bool] = {}

    def sensitive(key: str) -> bool:
        # Scope the cache to one record so dynamic source keys cannot persist.
        if key not in sensitive_keys:
            sensitive_keys[key] = _is_sensitive_key(key)
        return sensitive_keys[key]

    while pos < n:
        pos = _skip_ws(text, pos, n)
        if pos >= n:
            break
        tokens += 1
        if tokens > max_nodes * 4:
            raise FWSETParseError("FWSET exceeds the token limit.")
        ch = text[pos]

        if ch == ")":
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
            pos += 1
            continue

        if ch == ":":
            pos += 1
            match = _TOKEN.match(text, pos, n)
            key = match.group()
            pos = match.end()
            pos = _skip_ws(text, pos, n)
            if pos >= n or text[pos] != "(":
                # Bare :key without parenthesized value (rare, treat as boolean/flag)
                if not sensitive(key):
                    _add_attr(stack[-1]["attrs"], stack[-1]["repeated"], key, True)
                continue
            pos += 1  # consume '('
            nodes += 1
            if len(stack) >= max_depth or nodes > max_nodes:
                raise FWSETParseError("FWSET exceeds maximum depth or node limit.")
            stack.append({"key": key, "tag": None, "attrs": {}, "items": [], "repeated": set()})
            continue

        if ch == "(":
            pos += 1
            nodes += 1
            if len(stack) >= max_depth or nodes > max_nodes:
                raise FWSETParseError("FWSET exceeds maximum depth or node limit.")
            stack.append({"key": None, "tag": None, "attrs": {}, "items": [], "repeated": set()})
            continue

        if ch == '"':
            val, pos = _decode_quoted(text, pos + 1, n)
            cur = stack[-1]
            cur["items"].append(val)
            continue

        # Unquoted token inside a frame
        match = _TOKEN.match(text, pos, n)
        token = match.group()
        pos = match.end()
        cur = stack[-1]
        if cur["tag"] is None and not cur["attrs"] and not cur["items"]:
            # Could be a type tag like ReferenceObject or a scalar value like 10.0.0.1.
            # If followed by ':' or '(', _collapse_frame will treat it as _type;
            # if it's the only thing in the parens, _collapse_frame returns it as a scalar.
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
