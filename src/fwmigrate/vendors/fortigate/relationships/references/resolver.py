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
    include_predefined: bool = True,
):
    """Resolve one query without collapsing missing, ambiguity or unknown scope."""
    if scope.kind == "unknown":
        return resolution_type(status_type.SCOPE_UNVERIFIED)

    kinds = tuple(kinds)
    matches = [
        (kind, candidate)
        for kind in kinds
        for candidate in index.candidates(kind, scope=scope, name=name, parent=parent)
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

    implicit = implicit_reference_kind(name, kinds) if include_predefined and scope.kind == "vdom" else None
    if implicit is not None:
        return resolution_type(
            status_type.RESOLVED,
            kind=implicit,
            predefined=True,
        )
    return resolution_type(status_type.MISSING)


def resolve_scoped_reference(index, *, kind, vdom: str | None, name: str | None):
    """Return the exact-kind status through the canonical candidate lookup."""
    if not name:
        return "Not configured", None
    if vdom is None:
        return "Scope unverified", None
    if not vdom:
        return "Missing", None
    return index.lookup(
        kind,
        scope=source_scope("vdom", vdom),
        name=name,
    )


__all__ = ["resolve_reference", "resolve_scoped_reference"]
