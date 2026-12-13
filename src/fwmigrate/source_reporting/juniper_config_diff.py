"""Typed source-model diff for Junos configuration evidence."""

from __future__ import annotations

from typing import Any

_MAX_ROWS = 2_000


def _flatten(value: Any, path: str = "") -> dict[str, Any]:
    if hasattr(value, "model_dump"):
        value = value.model_dump(mode="json", exclude_none=False)
    if isinstance(value, dict):
        flattened: dict[str, Any] = {}
        for key in sorted(value, key=str):
            child_path = f"{path}.{key}" if path else str(key)
            flattened.update(_flatten(value[key], child_path))
        return flattened
    if isinstance(value, (list, tuple)):
        flattened = {}
        for index, child in enumerate(value):
            flattened.update(_flatten(child, f"{path}[{index}]"))
        if not value:
            flattened[path] = []
        return flattened
    return {path: value}


def _analysis_model(value: Any) -> Any:
    return getattr(value, "config", value)


def diff_juniper_configs(
    before: Any,
    after: Any,
    *,
    before_name: str = "Current",
    after_name: str = "Comparison",
) -> dict[str, Any]:
    """Compare typed Junos source state without implying deployability.

    Unmodeled source commands are outside the diff. The caller should retain
    source coverage and incomplete-evidence warnings alongside this result.
    """
    before_values = _flatten(_analysis_model(before))
    after_values = _flatten(_analysis_model(after))
    rows: list[dict[str, str]] = []
    counts = {"added": 0, "modified": 0, "removed": 0}
    all_paths = sorted(before_values.keys() | after_values.keys())
    for path in all_paths:
        old_present = path in before_values
        new_present = path in after_values
        old = before_values.get(path)
        new = after_values.get(path)
        if old_present and new_present and old == new:
            continue
        if not old_present:
            change_type, label, detail = "added", "Added", f"{path}: {new!r}"
        elif not new_present:
            change_type, label, detail = "removed", "Removed", f"{path}: {old!r}"
        else:
            change_type, label, detail = "modified", "Modified", f"{path}: {old!r} → {new!r}"
        counts[change_type] += 1
        if len(rows) < _MAX_ROWS:
            rows.append({"change": label, "item": path, "details": detail, "change_type": change_type})

    total = sum(counts.values())
    return {
        "vendor": "juniper_srx",
        "before_name": before_name,
        "after_name": after_name,
        "has_diff": total > 0,
        "summary": {**counts, "total": total},
        "domains": ([{
            "name": "Typed Junos Source Model",
            "count": min(total, _MAX_ROWS),
            "rows": rows,
        }] if rows else []),
        "truncated": total > _MAX_ROWS,
        "mode": "typed_source_configuration",
        "warning": "Unmodeled source commands are not included in this diff.",
    }
