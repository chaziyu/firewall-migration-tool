"""Immutable, analysis-owned effective-value indexes."""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Mapping

from ...model.common.source_identity import FGSourceIdentity
from ...relationships.references.models import ResolutionStatus


@dataclass(frozen=True, slots=True)
class EffectiveValueIndex:
    by_identity: Mapping[tuple[FGSourceIdentity, str], Any]
    ambiguous_identity_keys: frozenset[tuple[FGSourceIdentity, str]]

    @classmethod
    def build(cls, values) -> EffectiveValueIndex:
        identities: dict[tuple[FGSourceIdentity, str], Any] = {}
        ambiguous_identity: set[tuple[FGSourceIdentity, str]] = set()

        for value in values:
            identity = value.source_identity
            if identity is None:
                continue
            identity_key = (identity, value.field)
            if identity_key in identities:
                ambiguous_identity.add(identity_key)
            else:
                identities[identity_key] = value

        return cls(
            by_identity=MappingProxyType(identities),
            ambiguous_identity_keys=frozenset(ambiguous_identity),
        )

    def resolve_identity(self, identity: FGSourceIdentity, field: str):
        key = (identity, field)
        if key in self.ambiguous_identity_keys:
            return ResolutionStatus.AMBIGUOUS, None
        if key not in self.by_identity:
            return ResolutionStatus.MISSING, None
        return ResolutionStatus.RESOLVED, self.by_identity[key].value

    def resolve_fact(self, identity: FGSourceIdentity, field: str):
        key = (identity, field)
        if key in self.ambiguous_identity_keys:
            return ResolutionStatus.AMBIGUOUS, None
        if key not in self.by_identity:
            return ResolutionStatus.MISSING, None
        return ResolutionStatus.RESOLVED, self.by_identity[key]


def effective_value(derived, source, field):
    """Resolve a field through the source object's scoped identity."""
    context = getattr(derived, "transformation_context", None)
    index = getattr(context, "effective_value_index", None) if context is not None else None
    if index is None:
        return None
    identity = context.relationships.identity_for(source)
    if identity is None:
        return None
    status, value = index.resolve_identity(identity, field)
    return value if status is ResolutionStatus.RESOLVED else None


__all__ = ["EffectiveValueIndex", "effective_value"]
