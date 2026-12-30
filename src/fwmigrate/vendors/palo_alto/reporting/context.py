"""Shared PANReportContext uniting source models, derived views, validation, and accounting."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from fwmigrate.vendors.palo_alto.model.common.scope import pan_scope_identity
from ..identity import source_identity


@dataclass(frozen=True, slots=True)
class PANReportContext:
    """Single immutable context created once per analysis reporting request."""

    analysis: Any
    config: Any = field(init=False)
    derived: Any = field(init=False)
    validation: Any = field(init=False)
    accounting: Any = field(init=False)
    relationships: Any = field(init=False)
    transformations: Any = field(init=False)
    _reviews_by_identity: dict[tuple, tuple[str, ...]] = field(init=False, repr=False, compare=False)
    _reviews_by_scope_path_name: dict[tuple, tuple[str, ...]] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        config = self.analysis.config
        derived = self.analysis.derived
        validation = self.analysis.validation
        accounting = getattr(self.analysis, "accounting", None)
        by_id: dict[tuple, list[str]] = defaultdict(list)
        by_key: dict[tuple, list[str]] = defaultdict(list)
        for issue in validation.issues:
            if issue.source_identity:
                by_id[issue.source_identity].append(issue.message)
            if issue.scope_identity and issue.source_name:
                by_key[(issue.scope_identity, issue.source_path, issue.source_name)].append(issue.message)

        object.__setattr__(self, "config", config)
        object.__setattr__(self, "derived", derived)
        object.__setattr__(self, "validation", validation)
        object.__setattr__(self, "accounting", accounting)
        object.__setattr__(self, "relationships", getattr(derived, "relationships", None))
        object.__setattr__(self, "transformations", getattr(derived, "transformations", None))
        object.__setattr__(self, "_reviews_by_identity", {k: tuple(v) for k, v in by_id.items()})
        object.__setattr__(self, "_reviews_by_scope_path_name", {k: tuple(v) for k, v in by_key.items()})

    def scope_id(self, item: Any) -> str:
        scope = getattr(item, "scope", None)
        return pan_scope_identity(scope) if scope is not None else "<unscoped>"

    def review_reasons(self, item: Any) -> tuple[str, ...]:
        identity = source_identity(item)
        direct = self._reviews_by_identity.get(identity, ())
        if direct:
            return direct
        key = (self.scope_id(item), getattr(item, "source_path", None), getattr(item, "name", None))
        return self._reviews_by_scope_path_name.get(key, ())


__all__ = ["PANReportContext"]
