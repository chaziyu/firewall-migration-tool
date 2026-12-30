"""Dependency cycle validation rules over the unified relationship graph."""

from __future__ import annotations

from ..collector import PANValidationCollector
from ..context import PANValidationContext


def validate_dependencies(context: PANValidationContext, collector: PANValidationCollector) -> None:
    graph = getattr(context.relationships, "dependency_graph", None) if context.relationships is not None else None
    if graph is None:
        return
    for cycle in graph.detect_cycles():
        if not cycle:
            continue
        evidence = " -> ".join(cycle)
        collector.add(
            "warning",
            "dependency",
            f"circular dependency detected: {evidence}",
            code="PAN_DEPENDENCY_CYCLE",
            category="relationship",
            evidence=evidence,
        )


__all__ = ["validate_dependencies"]
