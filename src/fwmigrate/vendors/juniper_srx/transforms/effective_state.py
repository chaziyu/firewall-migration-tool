"""Read-only effective-state classification for explicit Junos source paths."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from .effective_lookup import context_local_path


class EffectivePathStateIndex:
    """Pre-indexed O(path_len) lookup for effective/inactive Junos paths."""

    __slots__ = ("_inactive", "_effective_prefixes")

    def __init__(self, view: dict[str, Any]) -> None:
        inactive: dict[str, set[tuple[str, ...]]] = {}
        for item in view.get("inactive_hierarchies", ()):
            ctx = item.get("context", "root")
            local = context_local_path(ctx, item.get("path") or ())
            if local is not None:
                inactive.setdefault(ctx, set()).add(local)

        effective_prefixes: dict[str, set[tuple[str, ...]]] = {}
        for item in view.get("effective_statements", ()):
            if item.get("status") != "EFFECTIVE":
                continue
            ctx = item.get("context", "root")
            statement = context_local_path(ctx, item.get("target_path") or ())
            if not statement:
                continue
            bucket = effective_prefixes.setdefault(ctx, set())
            for end in range(1, len(statement) + 1):
                bucket.add(statement[:end])

        self._inactive = inactive
        self._effective_prefixes = effective_prefixes

    def state(self, context: str, path: Sequence[str]) -> str | None:
        target = context_local_path(context, path)
        if not target:
            return None
        inactive = self._inactive.get(context)
        if inactive:
            for end in range(len(target) + 1):
                if target[:end] in inactive:
                    return "INACTIVE"
        prefixes = self._effective_prefixes.get(context)
        if prefixes and target in prefixes:
            return "EFFECTIVE"
        return None


def effective_path_state(view: dict[str, Any], context: str, path: Sequence[str]) -> str | None:
    """Return derived EFFECTIVE/INACTIVE state without changing source objects."""
    target = context_local_path(context, path)
    if not target:
        return None
    inactive = tuple(
        context_local_path(context, item.get("path") or ())
        for item in view.get("inactive_hierarchies", ())
        if item.get("context", "root") == context
    )
    if any(parent is not None and len(target) >= len(parent) and target[:len(parent)] == parent for parent in inactive):
        return "INACTIVE"

    for item in view.get("effective_statements", ()):
        if item.get("context", "root") != context or item.get("status") != "EFFECTIVE":
            continue
        statement = context_local_path(context, item.get("target_path") or ())
        if statement and len(statement) >= len(target) and statement[:len(target)] == target:
            return "EFFECTIVE"
    return None
