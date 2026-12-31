"""Occurrence-preserving FortiGate dependency access."""

from __future__ import annotations

from collections import defaultdict
from copy import deepcopy
from dataclasses import dataclass
import threading
from typing import Any, Iterable

from fwmigrate.analysis.objects.reference_graph import ReferenceGraphIndex

from ..model.common.scope import FGSourceScope
from ..model.common.source_identity import FGSourceIdentity
from ..model.config import FortiGateConfig
from .topology.context import TopologyBuildContext
from .references.index import ReferenceIndex
from .references.models import (
    ReferenceKind,
    ReferenceResolution,
    ResolutionStatus,
)
from .references.ipam import IPAMPoolIndex, build_ipam_pool_index
from .references.occurrences import ReferenceOccurrence, iter_reference_occurrences


@dataclass(frozen=True, slots=True)
class ResolutionQuery:
    """All inputs that can affect one scoped resolution."""

    scope: FGSourceScope
    name: str
    kinds: tuple[ReferenceKind, ...]
    parent: FGSourceIdentity | None = None
    options: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True, slots=True)
class RelationshipRecord:
    """One configured occurrence and its canonical resolution result."""

    occurrence: ReferenceOccurrence
    resolution: ReferenceResolution

    @property
    def source_object(self) -> Any:
        return self.occurrence.source_object

    @property
    def target_object(self) -> Any | None:
        return self.resolution.target

    @property
    def source_identity(self) -> FGSourceIdentity | None:
        return self.occurrence.source_identity

    @property
    def target_identity(self) -> FGSourceIdentity | None:
        return self.resolution.target_identity


class DependencyGraphView:
    """Native graph view with object IDs mapped back to source models."""

    def __init__(self, graph: ReferenceGraphIndex, objects_by_node: dict[str, Any]) -> None:
        self.graph = graph
        self._objects_by_node = objects_by_node
        self._nodes_by_object = {id(obj): node for node, obj in objects_by_node.items()}

    def node_for(self, obj: Any) -> str | None:
        return self._nodes_by_object.get(id(obj))

    def object_for(self, node: str) -> Any | None:
        return self._objects_by_node.get(node)

    def get_dependencies(self, object_ids, *, direction="forward", edge_types=None):
        return self.graph.get_dependencies(object_ids, direction=direction, edge_types=edge_types)


class RelationshipContext:
    """Session-scoped occurrence, resolution and direct reverse-access owner."""

    def __init__(self, references: ReferenceIndex, *, source_identities=None) -> None:
        self.references = references
        self._lock = threading.RLock()
        self._occurrences: list[ReferenceOccurrence] = []
        self._resolutions: dict[ResolutionQuery, ReferenceResolution] = {}
        self._identities_by_object: dict[int, FGSourceIdentity | None] = dict(source_identities or {})
        self._occurrences_by_source: dict[int, list[ReferenceOccurrence]] = defaultdict(list)
        self._occurrences_by_reference: dict[
            tuple[FGSourceScope, str], list[ReferenceOccurrence]
        ] = defaultdict(list)
        self._records: tuple[RelationshipRecord, ...] | None = None
        self._resolved_by_source: dict[int, list[RelationshipRecord]] | None = None
        self._resolved_by_target: dict[int, list[RelationshipRecord]] | None = None
        self._resolved: tuple[RelationshipRecord, ...] | None = None
        self._graph_views: dict[str, DependencyGraphView] = {}
        self._ipam_pool_indexes: dict[int, IPAMPoolIndex] = {}
        for _, candidate in references.iter_candidates():
            self._identities_by_object.setdefault(id(candidate.target), candidate.identity)

    def __deepcopy__(self, memo: dict[int, Any]) -> RelationshipContext:
        """Copy the source-backed records without copying synchronization state."""
        existing = memo.get(id(self))
        if existing is not None:
            return existing
        cloned = type(self)(deepcopy(self.references, memo))
        memo[id(self)] = cloned
        for occurrence in self._occurrences:
            cloned.add_occurrence(deepcopy(occurrence, memo))
        return cloned

    @property
    def occurrences(self) -> tuple[ReferenceOccurrence, ...]:
        return tuple(self._occurrences)

    @property
    def resolution_count(self) -> int:
        return len(self._resolutions)

    def identity_for(self, obj: Any | None) -> FGSourceIdentity | None:
        if obj is None:
            return None
        candidate = self._identities_by_object.get(id(obj))
        if candidate is not None:
            return candidate
        source_identity = getattr(obj, "source_identity", None)
        return source_identity if isinstance(source_identity, FGSourceIdentity) else None

    def add_occurrence(self, occurrence: ReferenceOccurrence) -> None:
        with self._lock:
            if occurrence.sequence != len(self._occurrences):
                raise ValueError("Reference occurrence sequence must be contiguous and ordered")
            self._occurrences.append(occurrence)
            if occurrence.source_object is not None:
                if occurrence.source_identity is not None:
                    self._identities_by_object.setdefault(id(occurrence.source_object), occurrence.source_identity)
                self._occurrences_by_source[id(occurrence.source_object)].append(occurrence)
            self._occurrences_by_reference[(occurrence.scope, occurrence.reference)].append(occurrence)
            self._records = None
            self._resolved = None
            self._resolved_by_source = None
            self._resolved_by_target = None
            self._graph_views.clear()

    def resolve_query(
        self,
        *,
        scope: FGSourceScope,
        name: str,
        kinds: Iterable[ReferenceKind],
        parent: FGSourceIdentity | None = None,
        options: tuple[tuple[str, str], ...] = (),
    ) -> ReferenceResolution:
        if options:
            raise ValueError("Relationship resolution options are not supported by the canonical resolver")
        query = ResolutionQuery(scope, name, tuple(kinds), parent, options)
        with self._lock:
            result = self._resolutions.get(query)
            if result is None:
                result = self.references.resolve(
                    scope=query.scope,
                    name=query.name,
                    kinds=query.kinds,
                    parent=query.parent,
                )
                self._resolutions[query] = result
            return result

    def ipam_pool_index(self, ipam: Any) -> IPAMPoolIndex:
        """Return the settings-owned pool-name index for this analysis."""
        key = id(ipam)
        with self._lock:
            index = self._ipam_pool_indexes.get(key)
            if index is None:
                index = build_ipam_pool_index(ipam)
                self._ipam_pool_indexes[key] = index
            elif index.parent is not ipam:
                raise RuntimeError("IPAM settings identity was reused within one analysis")
            return index

    def resolve_occurrence(self, occurrence: ReferenceOccurrence) -> ReferenceResolution:
        if occurrence.special_resolution_status is not None:
            status = (
                ResolutionStatus.RESOLVED
                if occurrence.special_resolution_status == "Resolved"
                else ResolutionStatus.MISSING
            )
            return ReferenceResolution(status)
        return self.resolve_query(
            scope=occurrence.scope,
            name=occurrence.reference,
            kinds=occurrence.allowed_kinds,
            parent=occurrence.parent,
            options=occurrence.resolution_options,
        )

    @property
    def records(self) -> tuple[RelationshipRecord, ...]:
        """Resolve each occurrence once, retaining unresolved and predefined results."""
        with self._lock:
            if self._records is None:
                self._records = tuple(
                    RelationshipRecord(occurrence, self.resolve_occurrence(occurrence))
                    for occurrence in self._occurrences
                )
            return self._records

    @property
    def resolved_dependencies(self) -> tuple[RelationshipRecord, ...]:
        with self._lock:
            if self._resolved is None:
                resolved: list[RelationshipRecord] = []
                by_source: dict[int, list[RelationshipRecord]] = defaultdict(list)
                by_target: dict[int, list[RelationshipRecord]] = defaultdict(list)
                for dependency in self.records:
                    occurrence, result = dependency.occurrence, dependency.resolution
                    if result.status is not ResolutionStatus.RESOLVED or result.predefined or result.target is None:
                        continue
                    resolved.append(dependency)
                    if occurrence.source_object is not None:
                        by_source[id(occurrence.source_object)].append(dependency)
                    by_target[id(result.target)].append(dependency)
                self._resolved = tuple(resolved)
                self._resolved_by_source = by_source
                self._resolved_by_target = by_target
            return self._resolved

    @property
    def unresolved_occurrences(self) -> tuple[tuple[ReferenceOccurrence, ReferenceResolution], ...]:
        return tuple(
            (record.occurrence, record.resolution)
            for record in self.records
            if record.resolution.status is not ResolutionStatus.RESOLVED
        )

    @property
    def predefined_occurrences(self) -> tuple[tuple[ReferenceOccurrence, ReferenceResolution], ...]:
        return tuple(
            (record.occurrence, record.resolution)
            for record in self.records
            if record.resolution.status is ResolutionStatus.RESOLVED and record.resolution.predefined
        )

    def occurrences_from(self, source: Any, *, field_name: str | None = None) -> tuple[ReferenceOccurrence, ...]:
        occurrences = self._occurrences_by_source.get(id(source), ())
        if field_name is None:
            return tuple(occurrences)
        return tuple(item for item in occurrences if item.source_field == field_name)

    def occurrences_to(
        self,
        *,
        scope: FGSourceScope,
        name: str,
        kinds: Iterable[ReferenceKind] | None = None,
    ) -> tuple[ReferenceOccurrence, ...]:
        """Return raw configured occurrences by exact visibility and name.

        This index intentionally includes unresolved and ambiguous names. Consumers
        that need resolved edges must use ``references_to`` instead.
        """
        occurrences = self._occurrences_by_reference.get((scope, name), ())
        if kinds is None:
            return tuple(occurrences)
        allowed = frozenset(kinds)
        return tuple(item for item in occurrences if allowed.intersection(item.allowed_kinds))

    def references_from(self, source: Any) -> tuple[RelationshipRecord, ...]:
        _ = self.resolved_dependencies
        return tuple((self._resolved_by_source or {}).get(id(source), ()))

    def references_to(self, target: Any) -> tuple[RelationshipRecord, ...]:
        _ = self.resolved_dependencies
        return tuple((self._resolved_by_target or {}).get(id(target), ()))

    def graph_view(
        self,
        name: str,
        edge_specs: Iterable[tuple[ReferenceOccurrence, ReferenceResolution, str]],
    ) -> DependencyGraphView:
        with self._lock:
            cached = self._graph_views.get(name)
            if cached is not None:
                return cached
            edges = []
            objects_by_node: dict[str, Any] = {}
            for occurrence, result, edge_type in edge_specs:
                if (
                    result.status is not ResolutionStatus.RESOLVED
                    or result.predefined
                    or result.target is None
                    or occurrence.source_object is None
                ):
                    continue
                source_node = f"fortigate-object:{id(occurrence.source_object):x}"
                target_node = f"fortigate-object:{id(result.target):x}"
                objects_by_node[source_node] = occurrence.source_object
                objects_by_node[target_node] = result.target
                edges.append((source_node, target_node, edge_type, occurrence.source_field, "resolved"))
            graph = ReferenceGraphIndex.build(list(objects_by_node), edges)
            view = DependencyGraphView(graph, objects_by_node)
            self._graph_views[name] = view
            return view

    def estimate_size(self) -> int:
        """A conservative size hint for analysis-cache admission."""
        return (
            256
            + len(self._occurrences) * 192
            + len(self._resolutions) * 160
            + len(self._occurrences_by_source) * 72
            + sum(len(items) for items in self._occurrences_by_source.values()) * 8
            + len(self._occurrences_by_reference) * 96
            + sum(len(items) for items in self._occurrences_by_reference.values()) * 8
            + sum(view.graph.memory_usage_bytes() for view in self._graph_views.values())
            + sum(
                len(index.pools_by_name) * 96
                + sum(len(pools) for pools in index.pools_by_name.values()) * 16
                for index in self._ipam_pool_indexes.values()
            )
        )


def build_relationship_context(
    config: FortiGateConfig,
    references: ReferenceIndex,
    *,
    derived_cache=None,
    cache_key: tuple[str, str] | None = None,
    topology_context: TopologyBuildContext,
    source_identities,
) -> RelationshipContext:
    """Build or retrieve the context scoped to one immutable source analysis."""

    def build() -> RelationshipContext:
        context = RelationshipContext(references, source_identities=source_identities)
        for occurrence in iter_reference_occurrences(
            config,
            context=context,
            topology_context=topology_context,
        ):
            context.add_occurrence(occurrence)
        return context

    if derived_cache is not None and cache_key is not None:
        return derived_cache.get_or_build_derived(
            *cache_key,
            "fortigate.relationship_context",
            build,
        )
    return build()


__all__ = [
    "DependencyGraphView",
    "ReferenceOccurrence",
    "RelationshipContext",
    "RelationshipRecord",
    "ResolutionQuery",
    "build_relationship_context",
]
