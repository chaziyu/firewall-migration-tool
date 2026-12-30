"""Recursive dependency traversal, impact analysis, and scoped closure helpers."""

from __future__ import annotations

from collections.abc import Sequence

from .graph import PANDependencyGraph


def forward_dependencies(
    dep_graph: PANDependencyGraph,
    object_ids: Sequence[str],
    *,
    edge_types: Sequence[str] | None = None,
) -> list[list[str]]:
    """Return transitive forward dependencies for each object ID."""
    return dep_graph.dependencies(object_ids, direction="forward", edge_types=edge_types)


def impact_analysis(
    dep_graph: PANDependencyGraph,
    object_ids: Sequence[str],
    *,
    edge_types: Sequence[str] | None = None,
) -> list[list[str]]:
    """Return transitive reverse dependents impacted by modifying or removing each object."""
    return dep_graph.dependencies(object_ids, direction="reverse", edge_types=edge_types)


def dependency_closure(
    dep_graph: PANDependencyGraph,
    roots: Sequence[str],
    *,
    edge_types: Sequence[str] | None = None,
) -> frozenset[str]:
    """Return the deduplicated set of root IDs and all their forward dependencies."""
    closure: set[str] = set(roots)
    for deps in dep_graph.dependencies(roots, direction="forward", edge_types=edge_types):
        closure.update(deps)
    return frozenset(closure)


__all__ = ["dependency_closure", "forward_dependencies", "impact_analysis"]
