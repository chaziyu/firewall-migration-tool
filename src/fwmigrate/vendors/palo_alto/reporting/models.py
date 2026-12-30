"""Unified Palo Alto reporting dataset, section specification, and contract models."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True, slots=True)
class PANReportSectionSpec:
    """Authoritative registration for a single PAN-OS report section."""

    section_id: str
    domain: str
    projector: Callable[..., Iterable[dict[str, Any]]]
    fields: tuple[str, ...] = ()
    web_key: str | None = None
    excel_sheet: str | None = None
    deferred: bool = True


@dataclass(frozen=True, slots=True)
class PANReportDataset:
    """Lazy, format-neutral report dataset backed by a shared PANReportContext."""

    context: Any
    sections: dict[str, PANReportSectionSpec] = field(default_factory=dict)
    _cache: dict[str, tuple[dict[str, Any], ...]] = field(default_factory=dict, init=False, repr=False, compare=False)

    def section_rows(self, section_id: str) -> tuple[dict[str, Any], ...]:
        """Materialize and cache a single section lazily on first request."""
        cached = self._cache.get(section_id)
        if cached is not None:
            return cached
        spec = self.sections.get(section_id)
        if spec is None:
            raise KeyError(f"Unknown PAN-OS report section: {section_id!r}")
        rows = tuple(spec.projector(self.context))
        self._cache[section_id] = rows
        return rows

    def iter_section_rows(self, section_id: str) -> Iterable[dict[str, Any]]:
        """Stream rows for a section without forcing full materialization."""
        cached = self._cache.get(section_id)
        if cached is not None:
            return cached
        spec = self.sections.get(section_id)
        if spec is None:
            raise KeyError(f"Unknown PAN-OS report section: {section_id!r}")
        return spec.projector(self.context)


__all__ = ["PANReportDataset", "PANReportSectionSpec"]
