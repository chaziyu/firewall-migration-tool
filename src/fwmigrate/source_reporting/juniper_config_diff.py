"""Typed source-model diff for Junos configuration evidence."""

from __future__ import annotations

import hashlib
import json
from typing import Any

_MAX_ROWS = 2_000
_PROVENANCE_FIELDS = frozenset({
    "field_provenance",
    "field_candidate_history",
    "member_candidate_history",
    "non_effective_candidate_history",
    "provenance",
    "source_metadata",
    "source_order",
    "line_number",
    "normalized_line_number",
})


def _flatten(value: Any, path: str = "") -> dict[str, Any]:
    if hasattr(value, "model_dump"):
        value = value.model_dump(mode="json", exclude_none=False)
    if isinstance(value, dict):
        flattened: dict[str, Any] = {}
        for key in sorted(value, key=str):
            if str(key) in _PROVENANCE_FIELDS:
                continue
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


def _source_statements(value: Any) -> dict[str, dict[str, Any]]:
    inventory = getattr(value, "inventory_items", ())
    occurrences: dict[str, int] = {}
    statements = {}
    commands = [command for item in inventory for command in getattr(item, "commands", ())]
    commands.sort(key=lambda command: command.line_number or 0)
    for command in commands:
        encoded = json.dumps(
            [command.source_context, command.operation, command.key, command.values],
            ensure_ascii=False,
            separators=(",", ":"),
        )
        occurrence = occurrences.get(encoded, 0)
        occurrences[encoded] = occurrence + 1
        digest = hashlib.sha256(encoded.encode("utf-8")).hexdigest()[:16]
        path = f"source_statement.{digest}[{occurrence}]"
        display = " ".join((command.operation, command.key, *command.values)).strip()
        statements[path] = {
            "statement": display,
            "status": command.status,
            "source_context": command.source_context,
        }
    return statements


def diff_juniper_configs(
    before: Any,
    after: Any,
    *,
    before_name: str = "Current",
    after_name: str = "Comparison",
) -> dict[str, Any]:
    """Compare typed, effective, and inventory-backed Junos source evidence."""
    before_analysis = before
    after_analysis = after
    before_values = {f"explicit.{path}": value for path, value in _flatten(_analysis_model(before)).items()}
    after_values = {f"explicit.{path}": value for path, value in _flatten(_analysis_model(after)).items()}
    before_effective = getattr(getattr(before_analysis, "derived", None), "effective_objects", ())
    after_effective = getattr(getattr(after_analysis, "derived", None), "effective_objects", ())
    before_values.update({f"effective.{path}": item for path, item in _flatten(before_effective).items()})
    after_values.update({f"effective.{path}": item for path, item in _flatten(after_effective).items()})
    before_values.update({f"source.{path}": item for path, item in _flatten(_source_statements(before_analysis)).items()})
    after_values.update({f"source.{path}": item for path, item in _flatten(_source_statements(after_analysis)).items()})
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
            "name": "Junos Configuration Evidence",
            "count": min(total, _MAX_ROWS),
            "rows": rows,
        }] if rows else []),
        "truncated": total > _MAX_ROWS,
        "mode": "typed_effective_and_source_statements",
        "warning": "Unmodeled source statements found in the sanitized inventory are included. Transcript wrappers, comments, and statements omitted by incomplete collection evidence may not appear.",
    }
