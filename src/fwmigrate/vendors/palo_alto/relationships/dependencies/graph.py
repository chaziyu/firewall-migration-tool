"""Unified PAN-OS dependency graph backed by shared ReferenceGraphIndex."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from fwmigrate.analysis.objects.reference_graph import ReferenceGraphIndex
from fwmigrate.vendors.palo_alto.model.common.scope import pan_scope_identity
from ..models import PANReferenceResolution


def node_key(family: str, scope: str, name: str, source_record_id: int | None = None) -> str:
    """Return a stable CSR graph node key for a scoped PAN-OS object."""
    base = f"{family}\x00{scope}\x00{name}"
    return f"{base}\x00record:{source_record_id}" if source_record_id is not None else base


def parse_node_key(key: str) -> tuple[str, str, str, int | None]:
    """Split a CSR graph node key into family, scope, name, and occurrence ID."""
    family, _, rest = key.partition("\x00")
    scope, _, rest = rest.partition("\x00")
    name, separator, occurrence = rest.partition("\x00record:")
    return family, scope, name, int(occurrence) if separator else None


@dataclass(frozen=True, slots=True)
class PANDependencyGraph:
    """Immutable wrapper over ReferenceGraphIndex built from canonical resolutions."""

    graph: ReferenceGraphIndex
    node_ids: frozenset[str]

    def forward_references(self, object_id: str) -> tuple[tuple[str, str, str, str], ...]:
        return tuple(self.graph.get_references([object_id])[0])

    def reverse_references(self, object_id: str) -> tuple[tuple[str, str, str, str], ...]:
        return tuple(self.graph.get_reverse_references([object_id])[0])

    def dependencies(
        self,
        object_ids: Sequence[str],
        *,
        direction: str = "forward",
        edge_types: Sequence[str] | None = None,
    ) -> list[list[str]]:
        return self.graph.get_dependencies(object_ids, direction=direction, edge_types=edge_types)

    def detect_cycles(self, *, edge_types: Sequence[str] | None = None) -> list[list[str]]:
        return self.graph.detect_cycles(edge_types=edge_types)


def build_dependency_graph(
    resolutions: Sequence[PANReferenceResolution],
    reference_index=None,
) -> PANDependencyGraph:
    """Construct a single CSR ReferenceGraphIndex from resolved PAN-OS references."""
    nodes: dict[str, tuple[str, str, str, str, bool]] = {}
    edges: list[tuple[str, str, str, str, str]] = []

    if reference_index is not None:
        typed_record_ids = {
            item.source_record_id for item in reference_index.objects
            if item.source_record_id is not None
        }
        for item in reference_index.objects:
            scope = pan_scope_identity(item.scope) if item.scope else "<unscoped>"
            object_id = node_key(item.family, scope, item.name, item.source_record_id)
            nodes[object_id] = (object_id, scope, item.family, item.name, True)
        for item in reference_index.source_objects:
            if item.source_record_id is not None and item.source_record_id in typed_record_ids:
                continue
            scope = pan_scope_identity(item.scope) if item.scope else "<unscoped>"
            object_id = node_key(item.family, scope, item.name, item.source_record_id)
            nodes.setdefault(object_id, (object_id, scope, item.family, item.name, False))

    for res in resolutions:
        # Only confirmed references become dependency edges. Source-only,
        # ambiguous, and unresolved evidence remains in PANRelationshipResult.
        if not res.owner_name or res.status != "RESOLVED":
            continue
        owner_family = res.owner_family or "unknown"
        owner_scope = pan_scope_identity(res.source_scope) if res.source_scope else "<unscoped>"
        src_id = node_key(owner_family, owner_scope, res.owner_name, res.owner_source_record_id)
        if src_id not in nodes:
            nodes[src_id] = (src_id, owner_scope, owner_family, res.owner_name, True)

        target_scope = (
            pan_scope_identity(res.resolved_target_scope)
            if res.resolved_target_scope is not None
            else owner_scope
        )
        dst_id = node_key(res.expected_family, target_scope, res.reference_name, res.target_source_record_id)
        if dst_id not in nodes:
            nodes[dst_id] = (
                dst_id,
                target_scope,
                res.expected_family,
                res.reference_name,
                res.status == "RESOLVED",
            )

        edges.append((src_id, dst_id, res.expected_family, res.owner_field, res.status.lower()))

    graph = ReferenceGraphIndex.build(list(nodes.values()), edges)
    return PANDependencyGraph(graph=graph, node_ids=frozenset(nodes))


__all__ = [
    "PANDependencyGraph",
    "build_dependency_graph",
    "node_key",
    "parse_node_key",
]
