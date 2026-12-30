"""Common scope and identity helpers for PAN-OS validation rules."""

from __future__ import annotations

from collections import defaultdict
from typing import Any


def scope_key(item: Any) -> str:
    """Return a JSON key representing the item's explicit scope ownership."""
    scope = getattr(item, "scope", None)
    return scope.model_dump_json() if scope else "<unscoped>"


def group_by_name(items) -> dict[str, list[Any]]:
    """Group named source objects by their explicit name."""
    grouped: dict[str, list[Any]] = defaultdict(list)
    for item in items:
        name = getattr(item, "name", None)
        if name:
            grouped[name].append(item)
    return grouped


def check_duplicate_names(collector, family: str, items, *, code: str = "PAN_DUPLICATE_OBJECT") -> None:
    """Report duplicate named objects within the same explicit scope."""
    seen: dict[tuple[str, str | None], Any] = {}
    for item in items:
        name = getattr(item, "name", None)
        if not name:
            continue
        key = (scope_key(item), name)
        if key in seen:
            collector.add(
                "error",
                "identity",
                f"duplicate {family} name {name!r} in the same scope",
                item,
                "name",
                code=code,
                object_type=family,
            )
        else:
            seen[key] = item


__all__ = ["check_duplicate_names", "group_by_name", "scope_key"]
