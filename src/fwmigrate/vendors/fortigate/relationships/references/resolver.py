"""Typed scope-aware reference resolution."""

from __future__ import annotations

from collections.abc import Iterable

from ...model.common.scope import FGSourceScope, source_scope
from ...model.common.source_identity import FGSourceIdentity
from .predefined import implicit_reference_kind


def resolve_reference(
    index,
    *,
    scope: FGSourceScope,
    name: str,
    kinds: Iterable[object],
    parent: FGSourceIdentity | None = None,
    resolution_type,
    status_type,
):
    """Resolve one query without collapsing missing, ambiguity or unknown scope."""
    if scope.kind == "unknown":
        return resolution_type(status_type.SCOPE_UNVERIFIED)

    kinds = tuple(kinds)
    matches = [
        (kind, candidate)
        for kind in kinds
        for candidate in index._candidates_for(kind, scope=scope, name=name, parent=parent)
        if candidate.target is not None
    ]
    if len(matches) == 1:
        kind, candidate = matches[0]
        return resolution_type(
            status_type.RESOLVED,
            kind=kind,
            target=candidate.target,
            target_identity=candidate.identity,
            candidates=(candidate.identity,),
        )
    if matches:
        return resolution_type(
            status_type.AMBIGUOUS,
            candidates=tuple(candidate.identity for _, candidate in matches),
        )

    implicit = implicit_reference_kind(name, kinds) if scope.kind == "vdom" else None
    if implicit is not None:
        return resolution_type(
            status_type.RESOLVED,
            kind=implicit,
            predefined=True,
        )
    return resolution_type(status_type.MISSING)


def resolve_scoped_reference(index, *, kind, vdom: str | None, name: str | None):
    """Compatibility status adapter over the typed exact-scope resolver."""
    if not name:
        return "Not configured", None
    if vdom is None:
        return "Scope unverified", None
    if not vdom:
        return "Missing", None
    result = index.resolve(
        scope=source_scope("vdom", vdom),
        name=name,
        kinds=(kind,),
    )
    # These report helpers historically describe configured source targets;
    # implicit FortiOS built-ins remain handled by the feature-specific rules.
    if result.predefined:
        return "Missing", None
    return result.status.value, result.target if result.status.value == "Resolved" else None


__all__ = ["resolve_reference", "resolve_scoped_reference"]
