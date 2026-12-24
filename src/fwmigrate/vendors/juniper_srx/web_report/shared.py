from __future__ import annotations

from dataclasses import fields
from enum import Enum
from functools import lru_cache
from typing import Any

from ..extraction import is_sensitive_key, sanitize_tokens

_PRIMITIVE_TYPES = frozenset((str, int, float, bool))


@lru_cache(maxsize=256)
def _dataclass_field_names(cls: type[Any]) -> tuple[str, ...]:
    return tuple(field.name for field in fields(cls))


@lru_cache(maxsize=4096)
def _key_meta(key: str) -> tuple[str, bool]:
    normalized = key.lower().replace("-", "_")
    return normalized, is_sensitive_key(normalized)


def _project_dict(value: dict[Any, Any]) -> dict[str, Any]:
    projected: dict[str, Any] = {}
    for raw_key, item in value.items():
        normalized_key, sensitive = _key_meta(
            raw_key if type(raw_key) is str else str(raw_key)
        )
        if sensitive:
            projected[normalized_key] = "[REDACTED]"
        elif (
            normalized_key == "tokens"
            and isinstance(item, list)
            and all(isinstance(token, str) for token in item)
        ):
            projected[normalized_key] = sanitize_tokens(item)
        else:
            projected[normalized_key] = _project(item)
    return projected


def _project(value: Any, *, key: str | None = None) -> Any:
    if key is not None and _key_meta(key if type(key) is str else str(key))[1]:
        return "[REDACTED]"
    value_type = type(value)
    if value is None or value_type in _PRIMITIVE_TYPES:
        return value
    if isinstance(value, Enum):
        return value.value
    if value_type is dict or isinstance(value, dict):
        return _project_dict(value)
    if value_type is list or value_type is tuple or isinstance(value, (list, tuple)):
        return [_project(item) for item in value]
    if hasattr(value, "model_dump"):
        return _project_dict(value.model_dump(mode="python"))
    if hasattr(value_type, "__dataclass_fields__"):
        projected: dict[str, Any] = {}
        for name in _dataclass_field_names(value_type):
            normalized_key, sensitive = _key_meta(name)
            item = getattr(value, name)
            if sensitive:
                projected[normalized_key] = "[REDACTED]"
            elif (
                normalized_key == "tokens"
                and isinstance(item, list)
                and all(isinstance(token, str) for token in item)
            ):
                projected[normalized_key] = sanitize_tokens(item)
            else:
                projected[normalized_key] = _project(item)
        return projected
    return value
