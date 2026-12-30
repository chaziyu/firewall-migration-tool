"""Neutral safe model/raw source-detail projection for FortiGate reporting."""

from __future__ import annotations

from functools import cache, lru_cache
from typing import Any, Iterable

from pydantic import BaseModel

from ..security.extraction import (
    _FORTIOS_ENC_TOKEN_RE,
    _FORTIOS_ENC_VALUE_RE,
    _classify_source_key,
    _normalize_source_key,
)

_PRIMITIVE_TYPES = (str, int, float, bool)
_NON_STR_PRIMITIVE_TYPES = (int, float, bool)
_FIELD_REGULAR = 0
_FIELD_RAW_EXTRA = 1
_FIELD_EXPLICIT_FIELDS = 2


def _sanitize_inspected_detail(detail: Any) -> Any:
    """Sanitize a non-exempt pre-converted detail value without re-walking dicts."""
    t = type(detail)
    if t is str:
        if "ENC" in detail and _FORTIOS_ENC_VALUE_RE.match(detail):
            return "[REDACTED]"
        return detail
    if t is list:
        if (
            len(detail) == 2
            and detail[0] == "ENC"
            and type(detail[1]) is str
            and _FORTIOS_ENC_TOKEN_RE.match(detail[1])
        ):
            return "[REDACTED]"
        return [
            "[REDACTED]"
            if (type(item) is str or isinstance(item, str))
            and "ENC" in item
            and _FORTIOS_ENC_VALUE_RE.match(item)
            else item
            for item in detail
        ]
    if isinstance(detail, str) and "ENC" in detail and _FORTIOS_ENC_VALUE_RE.match(detail):
        return "[REDACTED]"
    return detail


def sanitize_pre_sanitized_field(key: str, detail: Any) -> Any:
    """Sanitize a field whose nested dict/BaseModel values were already sanitized by source_details."""
    norm_key = _normalize_source_key(key)
    classification = _classify_source_key(norm_key)
    if classification == 1:
        return detail
    if classification == 2:
        return "[REDACTED]"
    return _sanitize_inspected_detail(detail)


@cache
def _all_model_field_specs(
    model_type: type[BaseModel],
) -> tuple[tuple[str, str, int, int], ...]:
    specs: list[tuple[str, str, int, int]] = []
    for name in model_type.model_fields:
        if name in {"source_scope", "source_key", "source_parents", "unset_fields"}:
            continue
        if name == "raw_extra":
            specs.append(("raw_extra", "additional_settings", _FIELD_RAW_EXTRA, 0))
        elif name == "explicit_fields":
            specs.append(("explicit_fields", "explicit_fields", _FIELD_EXPLICIT_FIELDS, 0))
        else:
            norm_key = _normalize_source_key(name)
            specs.append((name, norm_key, _FIELD_REGULAR, int(_classify_source_key(norm_key))))
    return tuple(specs)


@lru_cache(maxsize=256)
def _projected_model_field_specs(
    model_type: type[BaseModel],
    allowed_fields: frozenset[str],
) -> tuple[tuple[str, str, int, int], ...]:
    return tuple(
        spec
        for spec in _all_model_field_specs(model_type)
        if spec[2] != _FIELD_REGULAR or spec[1] in allowed_fields
    )


@lru_cache(maxsize=64)
def _allowed_field_set(fields: tuple[str, ...]) -> frozenset[str]:
    return frozenset(fields)


def _convert_and_sanitize_list(items: list[Any], *, inspect_enc: bool) -> Any:
    if (
        inspect_enc
        and len(items) == 2
        and items[0] == "ENC"
        and type(items[1]) is str
        and _FORTIOS_ENC_TOKEN_RE.match(items[1])
    ):
        return "[REDACTED]"
    result: list[Any] = []
    append = result.append
    for elem in items:
        elem_type = type(elem)
        if elem is None or elem_type in _NON_STR_PRIMITIVE_TYPES:
            append(elem)
        elif elem_type is str:
            if inspect_enc and "ENC" in elem and _FORTIOS_ENC_VALUE_RE.match(elem):
                append("[REDACTED]")
            else:
                append(elem)
        else:
            converted = source_details(elem)
            if inspect_enc and isinstance(converted, str) and "ENC" in converted and _FORTIOS_ENC_VALUE_RE.match(converted):
                append("[REDACTED]")
            else:
                append(converted)
    return result


def source_details(
    value: Any,
    *,
    allowed_fields: frozenset[str] | None = None,
) -> Any:
    """Retain explicit source detail and safe nested evidence without adding defaults."""
    if value is None or type(value) in _PRIMITIVE_TYPES:
        return value
    t = type(value)
    if t is dict:
        row: dict[str, Any] = {}
        for key, item in value.items():
            norm_key = _normalize_source_key(key)
            classification = _classify_source_key(norm_key)
            if classification == 2:
                row[norm_key] = "[REDACTED]"
                continue
            if item is None:
                row[norm_key] = None
                continue
            item_type = type(item)
            if item_type in _NON_STR_PRIMITIVE_TYPES:
                row[norm_key] = item
            elif item_type is str:
                row[norm_key] = (
                    "[REDACTED]"
                    if classification == 0 and "ENC" in item and _FORTIOS_ENC_VALUE_RE.match(item)
                    else item
                )
            elif item_type is list:
                row[norm_key] = _convert_and_sanitize_list(item, inspect_enc=(classification == 0))
            else:
                detail = source_details(item)
                row[norm_key] = detail if classification == 1 else _sanitize_inspected_detail(detail)
        return row
    if t is list or t is tuple:
        return [source_details(item) for item in value]
    if isinstance(value, BaseModel):
        row = {}
        fields_set = value.model_fields_set
        field_specs = (
            _projected_model_field_specs(t, allowed_fields)
            if allowed_fields is not None
            else _all_model_field_specs(t)
        )
        for name, target_key, field_kind, classification in field_specs:
            item = getattr(value, name)
            if field_kind == _FIELD_RAW_EXTRA:
                row[target_key] = source_details(item)
                continue
            if field_kind == _FIELD_EXPLICIT_FIELDS:
                row[target_key] = sorted(item)
                continue
            item_type = type(item)
            if item_type is list and not item and name not in fields_set:
                row[target_key] = None
                continue
            if classification == 2:
                row[target_key] = "[REDACTED]"
                continue
            if item is None or item_type in _NON_STR_PRIMITIVE_TYPES:
                row[target_key] = item
            elif item_type is str:
                row[target_key] = (
                    "[REDACTED]"
                    if classification == 0 and "ENC" in item and _FORTIOS_ENC_VALUE_RE.match(item)
                    else item
                )
            elif item_type is list:
                row[target_key] = _convert_and_sanitize_list(item, inspect_enc=(classification == 0))
            else:
                detail = source_details(item)
                row[target_key] = detail if classification == 1 else _sanitize_inspected_detail(detail)
        return row
    if isinstance(value, (list, tuple)):
        return [source_details(item) for item in value]
    if isinstance(value, (set, frozenset)):
        return sorted(value)
    return value


def source_rows(items: Iterable[Any], fields: tuple[str, ...] | frozenset[str]) -> list[dict[str, Any]]:
    """Project reviewed source fields plus sanitized evidence and explicitness."""
    allowed = fields if isinstance(fields, frozenset) else _allowed_field_set(tuple(fields))
    keep: frozenset[str] | None = None
    rows = []
    for item in items:
        if isinstance(item, BaseModel):
            rows.append(source_details(item, allowed_fields=allowed))
        else:
            if keep is None:
                keep = allowed | {"additional_settings", "explicit_fields"}
            details = source_details(item)
            rows.append({key: value for key, value in details.items() if key in keep})
    return rows
