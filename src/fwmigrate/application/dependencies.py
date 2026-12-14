"""Explicit dependency injection container for application services."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from fwmigrate.collection.snapshot import MAX_BYTES


@dataclass
class ApplicationDependencies:
    """Runtime dependencies injected into transport-independent application services."""

    source_reporters: Any
    source_collectors: Any = None
    migration_planners: Any = None
    migration_workflows: Any = None
    analysis_cache: Any = None
    sealed_source_store: Any = None
    source_session_store: Any = None
    session_coordinator: Any = None
    max_source_bytes: int = MAX_BYTES
    object_reuse_classifier: Any = None
