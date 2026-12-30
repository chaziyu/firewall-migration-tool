"""Shared JSON/cell-safe formatting helpers for reporting projections."""

from __future__ import annotations

from dataclasses import fields
from functools import lru_cache
from typing import Any


@lru_cache(maxsize=256)
def _dataclass_field_names(cls: type[Any]) -> tuple[str, ...]:
    return tuple(f.name for f in fields(cls))


def to_jsonable(value: Any) -> Any:
    """Convert Pydantic/dataclass/nested structures into JSON-safe primitives."""
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, dict):
        return {key: to_jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [to_jsonable(item) for item in value]
    if hasattr(value, "model_dump"):
        return value.model_dump()
    value_type = type(value)
    if hasattr(value_type, "__dataclass_fields__"):
        return {
            name: to_jsonable(getattr(value, name))
            for name in _dataclass_field_names(value_type)
        }
    return value


__all__ = ["to_jsonable"]
