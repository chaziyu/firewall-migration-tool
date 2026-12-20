from __future__ import annotations

from enum import Enum
from typing import Any

from ..extraction import is_sensitive_key
from .shared import _PRIMITIVE_TYPES, _project


def _inheritance_rows(view: dict[str, Any]) -> list[dict[str, Any]]:
    rows = [
        {"record_type": "statement", "scope": item.get("context"), **item}
        for item in view.get("effective_statements", ())
    ]
    for item in view.get("candidates", ()):
        provenance = item.get("provenance") or {}
        source_context = provenance.get("source_context") or {}
        kind = source_context.get("context_type") or "root"
        name = source_context.get("name")
        scope = f"{kind} {name}" if kind != "root" and name else kind
        rows.append(
            {
                "record_type": "candidate",
                "scope": scope,
                "origin": provenance.get("provenance_kind"),
                "source_group": provenance.get("source_group_name"),
                "target_path": item.get("target_path") or provenance.get("target_path"),
                "source_path": provenance.get("source_path"),
                "status": item.get("status"),
                "value": item.get("value"),
                "source_order": item.get("source_order"),
                "effective": item.get("effective"),
            }
        )
    rows.extend(
        {"record_type": "issue", "scope": item.get("context"), **item}
        for item in view.get("issues", ())
    )
    rows.extend(
        {
            "record_type": "activation",
            "scope": item.get("context"),
            "target_path": item.get("path"),
            "status": "INACTIVE",
        }
        for item in view.get("inactive_hierarchies", ())
    )
    return _project(rows)


def _inheritance_count(view: dict[str, Any]) -> int:
    return sum(
        len(view.get(key, ()))
        for key in (
            "effective_statements",
            "candidates",
            "issues",
            "inactive_hierarchies",
        )
    )


def _candidate_models(value: Any, seen: set[int] | None = None):
    if seen is None:
        seen = set()
    stack = [value]
    while stack:
        current = stack.pop()
        if current is None or type(current) in _PRIMITIVE_TYPES:
            continue
        current_type = type(current)
        if current_type is dict or isinstance(current, dict):
            values = [
                v
                for v in current.values()
                if v is not None and type(v) not in _PRIMITIVE_TYPES
            ]
            values.reverse()
            stack.extend(values)
        elif (
            current_type is list
            or current_type is tuple
            or isinstance(current, (list, tuple))
        ):
            values = [
                v for v in current if v is not None and type(v) not in _PRIMITIVE_TYPES
            ]
            values.reverse()
            stack.extend(values)
        elif hasattr(current, "__dict__"):
            identity = id(current)
            if identity in seen:
                continue
            seen.add(identity)
            history = getattr(current, "field_candidate_history", None)
            if history:
                yield history
            values = [
                v
                for v in vars(current).values()
                if v is not None and type(v) not in _PRIMITIVE_TYPES
            ]
            values.reverse()
            stack.extend(values)


def _candidate_count(config: Any) -> int:
    return sum(
        len(candidates)
        for history in _candidate_models(config)
        for candidates in history.values()
    )


def _detailed_provenance_rows(config: Any) -> list[dict[str, Any]]:
    rows = []
    for history in _candidate_models(config):
        for field, candidates in history.items():
            for candidate in candidates:
                rows.append(
                    {
                        "field": field,
                        "field_key": candidate.field_key,
                        "value": "[REDACTED]"
                        if is_sensitive_key(candidate.field_key)
                        else _project(candidate.value),
                        "target_path": candidate.target_path,
                        "status": candidate.status.value
                        if isinstance(candidate.status, Enum)
                        else candidate.status,
                        "effective": candidate.effective,
                        "provenance": _project(candidate.provenance),
                    }
                )
    return rows
