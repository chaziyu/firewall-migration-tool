"""Canonical SHA-256 fingerprinting and rendered command digest helpers."""

from __future__ import annotations

import dataclasses
from enum import Enum
import hashlib
import json
from typing import Any


def _canonicalize(value: Any, _seen: set[int]) -> Any:
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, Enum):
        return {"__enum__": f"{type(value).__qualname__}.{value.name}", "value": value.value}
    if isinstance(value, (bytes, bytearray)):
        return {"__bytes_sha256__": hashlib.sha256(value).hexdigest()}
    obj_id = id(value)
    if obj_id in _seen:
        return {"__cycle__": type(value).__qualname__}
    if isinstance(value, dict):
        _seen.add(obj_id)
        try:
            if all(isinstance(k, (str, int, float, bool)) or k is None for k in value.keys()):
                return {
                    ("null" if k is None else str(k)): _canonicalize(v, _seen)
                    for k, v in sorted(value.items(), key=lambda kv: repr(kv[0]))
                }
            return {
                "__dict__": [
                    [_canonicalize(k, _seen), _canonicalize(v, _seen)]
                    for k, v in sorted(value.items(), key=lambda kv: repr(kv[0]))
                ]
            }
        finally:
            _seen.discard(obj_id)
    if isinstance(value, (list, tuple)):
        _seen.add(obj_id)
        try:
            return [_canonicalize(item, _seen) for item in value]
        finally:
            _seen.discard(obj_id)
    if isinstance(value, (set, frozenset)):
        _seen.add(obj_id)
        try:
            return {
                "__set__": sorted(
                    json.dumps(_canonicalize(i, _seen), sort_keys=True, ensure_ascii=True)
                    for i in value
                )
            }
        finally:
            _seen.discard(obj_id)
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        _seen.add(obj_id)
        try:
            return {
                "__dataclass__": type(value).__qualname__,
                **{f.name: _canonicalize(getattr(value, f.name), _seen) for f in dataclasses.fields(value)},
            }
        finally:
            _seen.discard(obj_id)
    if hasattr(value, "to_dict"):
        _seen.add(obj_id)
        try:
            return _canonicalize(value.to_dict(), _seen)
        finally:
            _seen.discard(obj_id)
    return {"__repr__": repr(value)}


def canonical_digest(value: Any) -> str:
    """Return deterministic SHA-256 hex digest over canonical JSON serialization."""
    normalized = _canonicalize(value, set())
    encoded = json.dumps(
        normalized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def command_text(commands: list[str] | tuple[str, ...], *, trailing_newline: bool = True) -> str:
    """Render command lines to deterministic UTF-8 text."""
    text = "\n".join(commands)
    if trailing_newline and commands:
        return text + "\n"
    return text


def command_sha256(commands: list[str] | tuple[str, ...], *, trailing_newline: bool = True) -> str:
    """Compute SHA-256 hex digest over exact rendered UTF-8 command bytes."""
    return hashlib.sha256(command_text(commands, trailing_newline=trailing_newline).encode("utf-8")).hexdigest()


__all__ = [
    "canonical_digest",
    "command_sha256",
    "command_text",
]
