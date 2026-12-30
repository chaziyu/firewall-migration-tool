"""Cycle detection helpers over the unified PAN-OS dependency graph."""

from __future__ import annotations

from collections.abc import Sequence

from .graph import PANDependencyGraph


def detect_dependency_cycles(
    dep_graph: PANDependencyGraph,
    *,
    edge_types: Sequence[str] | None = None,
) -> tuple[tuple[str, ...], ...]:
    """Return all detected cycles across the dependency graph."""
    return tuple(tuple(cycle) for cycle in dep_graph.detect_cycles(edge_types=edge_types))


__all__ = ["detect_dependency_cycles"]
