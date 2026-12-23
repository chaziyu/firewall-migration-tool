from __future__ import annotations

from dataclasses import fields
from enum import Enum
from functools import lru_cache
from typing import Any

from fwmigrate.sanitization.secret_redaction import (
    _RAW_TEXT_KEYS,
    REDACTED_PLACEHOLDER,
    _normalize_kebab_key,
    is_sensitive_key,
    sanitize_raw_text,
)

_PRIMITIVES = frozenset((str, int, float, bool))


@lru_cache(maxsize=256)
def _dataclass_field_names(cls: type[Any]) -> tuple[str, ...]:
    return tuple(field.name for field in fields(cls))


@lru_cache(maxsize=4096)
def _key_meta(key: str) -> tuple[bool, bool, bool]:
    norm = _normalize_kebab_key(key)
    return (
        norm.endswith(("configured", "present")),
        is_sensitive_key(key),
        norm in _RAW_TEXT_KEYS,
    )


def _sanitize_raw_projected(value: Any) -> Any:
    if isinstance(value, str):
        return sanitize_raw_text(value)
    if isinstance(value, list):
        return [_sanitize_raw_projected(item) for item in value]
    return value


def _project_dict(value: dict[Any, Any]) -> dict[str, Any]:
    has_generator_id = "gid" in value
    projected: dict[str, Any] = {}
    for raw_key, item in value.items():
        key_str = raw_key if type(raw_key) is str else str(raw_key)
        if has_generator_id and key_str.lower() == "sid" and type(item) is int:
            projected[key_str] = item
            continue
        is_flag, sensitive, is_raw_text = _key_meta(key_str)
        if isinstance(item, bool) and is_flag:
            projected[key_str] = item
        elif sensitive:
            projected[key_str] = REDACTED_PLACEHOLDER
        else:
            child = _project(item)
            projected[key_str] = (
                _sanitize_raw_projected(child) if is_raw_text else child
            )
    return projected


def _project(value: Any) -> Any:
    value_type = type(value)
    if value is None or value_type in _PRIMITIVES:
        return value
    if isinstance(value, Enum):
        return value.value
    if value_type is dict or isinstance(value, dict):
        return _project_dict(value)
    if (
        value_type is list
        or value_type is tuple
        or value_type is set
        or isinstance(value, (list, tuple, set))
    ):
        return [_project(item) for item in value]
    if hasattr(value, "model_dump"):
        return _project_dict(value.model_dump(mode="python", by_alias=False))
    if hasattr(value_type, "__dataclass_fields__"):
        return _project_dict(
            {name: getattr(value, name) for name in _dataclass_field_names(value_type)}
        )
    return str(value)


def _refs(values):
    return [_project(v) for v in values or ()]


def ref_names(values):
    return [
        label
        for value in values or ()
        if (
            label := (
                value
                if isinstance(value, str)
                else (
                    value.get("resolved_name") or value.get("name") or value.get("uid") or value.get("reference") or value.get("resolved_uid")
                    if isinstance(value, dict)
                    else getattr(value, "name", None) or getattr(value, "uid", None)
                )
            )
        )
    ]


def build_domain_names(config: Any) -> dict[str, str]:
    return {
        domain.uid: domain.name
        for domain in getattr(config, "domains", ())
        if getattr(domain, "uid", None) and getattr(domain, "name", None)
    }


def display_scope(
    domain: str | None,
    domain_uid: str | None,
    domain_names: dict[str, str],
) -> str | None:
    if domain:
        return domain_names.get(domain, domain)
    if domain_uid:
        return domain_names.get(domain_uid, domain_uid)
    return None


def reference_fields(item, *, incoming_for):
    references = incoming_for(item)
    return {
        "incoming_references": references,
        "reference_count": len(references),
        "reference_coverage": "collected direct references only",
    }
