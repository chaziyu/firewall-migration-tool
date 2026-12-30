"""Unified PAN-OS dependency graph package."""

from __future__ import annotations

from .cycles import detect_dependency_cycles
from .graph import PANDependencyGraph, build_dependency_graph, node_key, parse_node_key
from .traversal import dependency_closure, forward_dependencies, impact_analysis

__all__ = [
    "PANDependencyGraph",
    "build_dependency_graph",
    "dependency_closure",
    "detect_dependency_cycles",
    "forward_dependencies",
    "impact_analysis",
    "node_key",
    "parse_node_key",
]
