"""Canonical scoped candidate index for FortiGate source references."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Iterator

from ...model.common.scope import FGSourceScope, source_scope
from ...model.common.source_identity import FGSourceIdentity
from .models import (
    DuplicateObject,
    ReferenceCandidate,
    ReferenceKey,
    ReferenceKind,
    ReferenceResolution,
    ResolvedReference,
    ResolutionStatus,
)


def _source_identity(target: Any) -> FGSourceIdentity | None:
    identity = getattr(target, "source_identity", None)
    return identity if isinstance(identity, FGSourceIdentity) else None


@dataclass(slots=True)
class ReferenceIndex:
    """One insertion-ordered source of truth for visible reference candidates."""

    _candidates_by_key: dict[ReferenceKey, list[ReferenceCandidate]] = field(
        default_factory=dict, init=False, repr=False, compare=False,
    )
    _candidates_by_name: dict[
        tuple[FGSourceScope, ReferenceKind, str], list[ReferenceCandidate]
    ] = field(default_factory=dict, init=False, repr=False, compare=False)
    _candidate_occurrences: list[tuple[ReferenceKey, ReferenceCandidate]] = field(
        default_factory=list, init=False, repr=False, compare=False,
    )
    _duplicates: list[DuplicateObject] = field(
        default_factory=list, init=False, repr=False, compare=False,
    )
    _vdom_kinds: set[ReferenceKind] = field(default_factory=set, init=False, repr=False, compare=False)

    def add(
        self,
        kind: ReferenceKind,
        *,
        vdom: str | None,
        name: str,
        target: Any,
        scope: FGSourceScope | None = None,
        parent: FGSourceIdentity | None = None,
        target_identity: FGSourceIdentity | None = None,
    ) -> None:
        scope = scope or source_scope("vdom", vdom)
        if scope.kind == "unknown" or not name:
            return
        identity = target_identity if target_identity is not None else _source_identity(target)
        key = ReferenceKey(scope, kind, name, parent)
        candidate = ReferenceCandidate(target, identity)
        self._candidates_by_key.setdefault(key, []).append(candidate)
        name_key = (scope, kind, name)
        name_candidates = self._candidates_by_name.setdefault(name_key, [])
        if name_candidates:
            label = scope.vdom if scope.kind == "vdom" else "global"
            self._duplicates.append(DuplicateObject(kind=kind, vdom=label, name=name))
        name_candidates.append(candidate)
        self._candidate_occurrences.append((key, candidate))
        if scope.kind == "vdom":
            self._vdom_kinds.add(kind)

    def iter_candidates(self) -> Iterator[tuple[ReferenceKey, ReferenceCandidate]]:
        """Iterate every candidate occurrence in registration order."""
        return iter(self._candidate_occurrences)

    def iter_visible_candidates(self) -> Iterator[tuple[ReferenceKey, Any]]:
        """Iterate the first target for each visible scope/kind/name in registration order."""
        for (scope, kind, name), candidates in self._candidates_by_name.items():
            if candidates:
                yield ReferenceKey(scope, kind, name), candidates[0].target

    def iter_visible_keys(self) -> Iterator[ReferenceKey]:
        for key, _ in self.iter_visible_candidates():
            yield key

    def iter_duplicates(self) -> Iterator[DuplicateObject]:
        """Iterate one duplicate record per repeated candidate occurrence."""
        return iter(self._duplicates)

    def has_kind(self, kind: ReferenceKind) -> bool:
        return kind in self._vdom_kinds

    def has_duplicate(
        self,
        kind: ReferenceKind,
        *,
        scope: FGSourceScope,
        name: str,
        parent: FGSourceIdentity | None = None,
    ) -> bool:
        return len(self._candidates_for(kind, scope=scope, name=name, parent=parent)) > 1

    def candidates(
        self,
        kind: ReferenceKind,
        *,
        scope: FGSourceScope,
        name: str,
        parent: FGSourceIdentity | None = None,
    ) -> tuple[ReferenceCandidate, ...]:
        """Return all occurrences for a visible name, or for one exact parent."""
        return self._candidates_for(kind, scope=scope, name=name, parent=parent)

    def _candidates_for(
        self,
        kind: ReferenceKind,
        *,
        scope: FGSourceScope,
        name: str,
        parent: FGSourceIdentity | None = None,
    ) -> tuple[ReferenceCandidate, ...]:
        if parent is not None:
            return tuple(self._candidates_by_key.get(ReferenceKey(scope, kind, name, parent), ()))
        return tuple(self._candidates_by_name.get((scope, kind, name), ()))

    def lookup(
        self,
        kind: ReferenceKind,
        *,
        scope: FGSourceScope,
        name: str,
        parent: FGSourceIdentity | None = None,
    ) -> tuple[str, Any | None]:
        """Return the exact-scope status and unique target, without built-ins."""
        if scope.kind == "unknown":
            return ResolutionStatus.SCOPE_UNVERIFIED.value, None
        candidates = tuple(
            candidate for candidate in self._candidates_for(kind, scope=scope, name=name, parent=parent)
            if candidate.target is not None
        )
        if len(candidates) > 1:
            return ResolutionStatus.AMBIGUOUS.value, None
        if candidates:
            return ResolutionStatus.RESOLVED.value, candidates[0].target
        return ResolutionStatus.MISSING.value, None

    def resolve(
        self,
        *,
        scope: FGSourceScope,
        name: str,
        kinds: Iterable[ReferenceKind],
        parent: FGSourceIdentity | None = None,
    ) -> ReferenceResolution:
        """Return the canonical typed result for one or more allowed kinds."""
        from .resolver import resolve_reference

        return resolve_reference(
            self,
            scope=scope,
            name=name,
            kinds=tuple(kinds),
            parent=parent,
            resolution_type=ReferenceResolution,
            status_type=ResolutionStatus,
        )

    def get(
        self,
        kind: ReferenceKind,
        *,
        vdom: str | None,
        name: str,
        parent: FGSourceIdentity | None = None,
    ) -> Any | None:
        return self.lookup(kind, scope=source_scope("vdom", vdom), name=name, parent=parent)[1]

    def resolve_any(
        self,
        *,
        vdom: str | None,
        name: str,
        kinds: Iterable[ReferenceKind],
        parent: FGSourceIdentity | None = None,
    ) -> ResolvedReference | None:
        return self.resolve_any_in_scope(
            scope=source_scope("vdom", vdom), name=name, kinds=kinds, parent=parent,
        )

    def resolve_any_in_scope(
        self,
        *,
        scope: FGSourceScope,
        name: str,
        kinds: Iterable[ReferenceKind],
        parent: FGSourceIdentity | None = None,
    ) -> ResolvedReference | None:
        resolution = self.resolve(scope=scope, name=name, kinds=kinds, parent=parent)
        if resolution.status is not ResolutionStatus.RESOLVED or resolution.kind is None:
            return None
        return ResolvedReference(
            resolution.kind,
            scope.vdom,
            name,
            resolution.target,
            resolution.predefined,
        )
