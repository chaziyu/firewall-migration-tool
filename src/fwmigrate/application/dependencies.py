"""Explicit dependency injection container and factory for application services."""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any

from fwmigrate.collection.snapshot import MAX_BYTES

_UNSET = object()


@dataclass
class ApplicationDependencies:
    """Runtime dependencies injected into transport-independent application services."""

    source_reporters: Any
    source_collectors: Any = None
    conversion_pairs: Any = None
    analysis_cache: Any = None
    sealed_source_store: Any = None
    source_session_store: Any = None
    session_coordinator: Any = None
    max_source_bytes: int = MAX_BYTES


def build_application_dependencies(
    *,
    base: ApplicationDependencies | None = None,
    source_reporters: Any = _UNSET,
    source_collectors: Any = _UNSET,
    conversion_pairs: Any = _UNSET,
    analysis_cache: Any = _UNSET,
    sealed_source_store: Any = _UNSET,
    source_session_store: Any = _UNSET,
    session_coordinator: Any = _UNSET,
    max_source_bytes: Any = _UNSET,
    use_cache: bool = True,
) -> ApplicationDependencies:
    """Construct or specialize ApplicationDependencies without duplicating registries."""
    if base is not None:
        resolved_analysis_cache = base.analysis_cache if analysis_cache is _UNSET else analysis_cache
        resolved_sealed_store = base.sealed_source_store if sealed_source_store is _UNSET else sealed_source_store
        resolved_session_store = base.source_session_store if source_session_store is _UNSET else source_session_store
        resolved_coordinator = base.session_coordinator if session_coordinator is _UNSET else session_coordinator
        return replace(
            base,
            source_reporters=base.source_reporters if source_reporters is _UNSET else source_reporters,
            source_collectors=base.source_collectors if source_collectors is _UNSET else source_collectors,
            conversion_pairs=base.conversion_pairs if conversion_pairs is _UNSET else conversion_pairs,
            analysis_cache=resolved_analysis_cache if use_cache else None,
            sealed_source_store=resolved_sealed_store if use_cache else None,
            source_session_store=resolved_session_store if use_cache else None,
            session_coordinator=resolved_coordinator if use_cache else None,
            max_source_bytes=base.max_source_bytes if max_source_bytes is _UNSET else int(max_source_bytes),
        )
    return ApplicationDependencies(
        source_reporters=None if source_reporters is _UNSET else source_reporters,
        source_collectors=None if source_collectors is _UNSET else source_collectors,
        conversion_pairs=None if conversion_pairs is _UNSET else conversion_pairs,
        analysis_cache=(None if analysis_cache is _UNSET else analysis_cache) if use_cache else None,
        sealed_source_store=(None if sealed_source_store is _UNSET else sealed_source_store) if use_cache else None,
        source_session_store=(None if source_session_store is _UNSET else source_session_store) if use_cache else None,
        session_coordinator=(None if session_coordinator is _UNSET else session_coordinator) if use_cache else None,
        max_source_bytes=MAX_BYTES if max_source_bytes is _UNSET else int(max_source_bytes),
    )
