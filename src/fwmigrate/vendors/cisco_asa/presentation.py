"""Secret-safe formatting shared by ASA workbook and web presentation."""

from __future__ import annotations

from dataclasses import fields
from functools import lru_cache
import json
from typing import Any

from fwmigrate.sanitization.secret_redaction import sanitize_raw_text
from fwmigrate.source_reporting.excel_style import excel_safe_value

_SENSITIVE = ("password", "secret", "credential", "private", "token", "psk", "key")
_PRIMITIVES = frozenset((int, float, bool))


@lru_cache(maxsize=2048)
def _key_meta(key: str) -> tuple[bool, bool]:
    folded = key.casefold()
    return folded.endswith(("_present", "_configured")), not any(word in folded for word in _SENSITIVE)


@lru_cache(maxsize=256)
def _false_default_fields(cls: type[Any]) -> frozenset[str]:
    model_fields = getattr(cls, "model_fields", None)
    if not model_fields:
        return frozenset()
    return frozenset(name for name, info in model_fields.items() if info.default is False)


@lru_cache(maxsize=256)
def _dataclass_field_names(cls: type[Any]) -> tuple[str, ...]:
    return tuple(field.name for field in fields(cls))


def _safe_key(key: str, value: Any) -> bool:
    is_flag, is_clean = _key_meta(key)
    if isinstance(value, bool) and is_flag:
        return True
    return is_clean


def source_value(record: Any, field_name: str) -> Any:
    """Return explicit ASA source state without presenting model defaults as configured."""
    if isinstance(record, dict):
        return record.get(field_name)
    value = getattr(record, field_name, None)
    if value is not False:
        return value
    explicit_fields = getattr(record, "explicit_fields", None)
    if explicit_fields is None or field_name in explicit_fields:
        return value
    if field_name in _false_default_fields(type(record)):
        return None
    return value


def source_explicit_fields(record: Any) -> str:
    return "; ".join(sorted(getattr(record, "explicit_fields", ())))


def safe_value(value: Any) -> Any:
    value_type = type(value)
    if value is None or value_type in _PRIMITIVES:
        return value
    if isinstance(value, str):
        return sanitize_raw_text(value)
    if isinstance(value, dict):
        out: dict[Any, Any] = {}
        for key, item in value.items():
            key_str = key if type(key) is str else str(key)
            if key_str.casefold() in {"raw_extra", "source_attributes"}:
                continue
            if _safe_key(key_str, item):
                out[key] = safe_value(item)
        return out
    if isinstance(value, (list, tuple, set)):
        return tuple(safe_value(item) for item in value)
    model_fields = getattr(value_type, "model_fields", None)
    if model_fields:
        out = {}
        for key in model_fields:
            if key in {"explicit_fields", "raw_extra", "source_attributes"}:
                continue
            item = source_value(value, key)
            if _safe_key(key, item):
                out[key] = safe_value(item)
        return out
    if hasattr(value_type, "__dataclass_fields__"):
        out = {}
        for name in _dataclass_field_names(value_type):
            item = getattr(value, name)
            if _safe_key(name, item):
                out[name] = safe_value(item)
        return out
    return value


def excel_value(value: Any) -> Any:
    value = safe_value(value)
    if isinstance(value, dict) or isinstance(value, (list, tuple)) and (
        not value or any(isinstance(item, (dict, list, tuple)) or item is None for item in value)
    ):
        value = json.dumps(value, ensure_ascii=False)
    elif isinstance(value, (list, tuple)):
        value = ", ".join(str(item) for item in value)
    return excel_safe_value(value)


def has_source_evidence(value: Any) -> bool:
    return bool(getattr(value, "explicit_fields", ()) or getattr(value, "raw_lines", ()) or
                getattr(value, "command_history", ()) or
                getattr(value, "source_attributes", {}).get("raw_commands"))


def management_records(config: Any, attribute: str):
    """Project explicitly configured management records with their source owner."""
    for context, owner in ((None, config), *((item.name, item) for item in config.contexts)):
        record = getattr(owner, attribute)
        if has_source_evidence(record):
            yield {"context": context, **{field: source_value(record, field)
                                         for field in type(record).model_fields}}
