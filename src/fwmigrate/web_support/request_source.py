"""Application dependency builder for request-owned source evidence."""

from __future__ import annotations

from typing import Any

from fwmigrate.application.contracts import AnalysisResult
from fwmigrate.application.dependencies import ApplicationDependencies, build_application_dependencies
from fwmigrate.application.errors import SourceCacheExpired
from fwmigrate.application.source.intake import (
    compute_source_digest,  # noqa: F401
    compute_source_digest_bytes,  # noqa: F401
)
from fwmigrate.collection import source_collectors
from fwmigrate.collection.snapshot import MAX_BYTES
from fwmigrate.conversion.registry import conversion_pairs
from fwmigrate.source_reporting import source_reporters

_DEFAULT_MAX_BYTES = MAX_BYTES

SourceCacheExpiredError = SourceCacheExpired
RequestSource = AnalysisResult


def _max_source_bytes(app: Any = None) -> int:
    if MAX_BYTES != _DEFAULT_MAX_BYTES:
        return MAX_BYTES
    if app is not None:
        return int(app.config.get("MAX_SOURCE_BYTES", MAX_BYTES))
    return MAX_BYTES


def build_app_dependencies_from_app(
    app: Any | None,
    *,
    collector_registry: Any = None,
    use_cache: bool = True,
) -> ApplicationDependencies:
    """Build ApplicationDependencies from an explicit app state object."""
    in_app = app is not None
    base = app.extensions.get("application_dependencies") if in_app else None
    active_collectors = collector_registry
    if active_collectors is None and in_app:
        active_collectors = app.config.get("SOURCE_COLLECTOR_REGISTRY")
    if active_collectors is None:
        active_collectors = base.source_collectors if base is not None else source_collectors

    if use_cache and in_app:
        analysis_cache = app.extensions.get("analysis_cache")
        sealed_source_store = app.extensions.get("sealed_source_store")
        source_session_store = app.extensions.get("source_session_store")
        coordinator = app.extensions.get("source_session_coordinator")
        if coordinator is not None and (
            coordinator.analysis_cache is not analysis_cache
            or coordinator.sealed_source_store is not sealed_source_store
            or coordinator.source_session_store is not source_session_store
        ):
            coordinator = None
    else:
        analysis_cache = None
        sealed_source_store = None
        source_session_store = None
        coordinator = None

    max_bytes = _max_source_bytes(app)
    if base is not None and use_cache and coordinator is base.session_coordinator:
        return build_application_dependencies(
            base=base,
            source_collectors=active_collectors,
            analysis_cache=analysis_cache,
            sealed_source_store=sealed_source_store,
            source_session_store=source_session_store,
            session_coordinator=coordinator,
            max_source_bytes=max_bytes,
            use_cache=True,
        )

    return build_application_dependencies(
        base=base,
        source_reporters=source_reporters,
        source_collectors=active_collectors,
        conversion_pairs=conversion_pairs,
        analysis_cache=analysis_cache,
        sealed_source_store=sealed_source_store,
        source_session_store=source_session_store,
        session_coordinator=coordinator,
        max_source_bytes=max_bytes,
        use_cache=use_cache,
    )
