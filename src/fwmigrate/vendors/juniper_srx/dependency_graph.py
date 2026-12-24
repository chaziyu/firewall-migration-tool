"""Context-scoped typed graph over Juniper dependency records."""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Literal


NodeIdentity = tuple[str, str, str | None]


def dependency_source_identity(scope: str | None, source_path: str, source_object: str | None) -> NodeIdentity:
    full_path = source_path
    if source_object:
        full_path = source_path if source_path.endswith(" " + source_object) else f"{source_path} {source_object}"
    return (scope or "root", full_path, None)


def dependency_target_identity(scope: str | None, target_path: str, target_name: str | None = None) -> NodeIdentity:
    return (scope or "root", target_path, target_name)


@dataclass(frozen=True, slots=True)
class JuniperDependencyEdge:
    source: NodeIdentity
    target: NodeIdentity | None
    candidate_targets: tuple[NodeIdentity, ...]
    source_path: str
    source_object: str | None
    source_field: str
    reference: str
    expected_type: str
    result: str
    resolution_status: str
    reason: str | None


@dataclass(frozen=True, slots=True)
class JuniperDependencyGraph:
    edges: tuple[JuniperDependencyEdge, ...]
    by_source: dict[NodeIdentity, tuple[JuniperDependencyEdge, ...]]
    by_target: dict[NodeIdentity, tuple[JuniperDependencyEdge, ...]]

    def traverse(
        self,
        start: NodeIdentity,
        *,
        direction: Literal["forward", "reverse"] = "reverse",
        max_depth: int = 64,
        include_inactive: bool = False,
    ) -> tuple[NodeIdentity, ...]:
        """Walk resolved edges with cycle protection and scope-safe identities."""

        if max_depth < 1:
            return ()
        visited = {start}
        queue = deque([(start, 0)])
        reached: list[NodeIdentity] = []
        while queue:
            current, depth = queue.popleft()
            if depth >= max_depth:
                continue
            edges = self.by_source.get(current, ()) if direction == "forward" else self.by_target.get(current, ())
            for edge in edges:
                if edge.resolution_status != "RESOLVED":
                    continue
                if not include_inactive and edge.result == "INACTIVE_SOURCE":
                    continue
                next_node = edge.target if direction == "forward" else edge.source
                if next_node is None or next_node in visited:
                    continue
                visited.add(next_node)
                reached.append(next_node)
                queue.append((next_node, depth + 1))
        return tuple(reached)


def build_juniper_dependency_graph(dependencies) -> JuniperDependencyGraph:
    edges: list[JuniperDependencyEdge] = []
    outgoing: dict[NodeIdentity, list[JuniperDependencyEdge]] = defaultdict(list)
    incoming: dict[NodeIdentity, list[JuniperDependencyEdge]] = defaultdict(list)
    for dependency in dependencies:
        source = dependency_source_identity(
            dependency.source_context, dependency.source_path, dependency.source_object,
        )
        target = (dependency_target_identity(dependency.source_context, dependency.target_path,
                                            dependency.target_name)
                 if dependency.target_path else None)
        candidates = tuple(
            dependency_target_identity(dependency.source_context, path)
            for path in dependency.candidate_target_paths
        )
        edge = JuniperDependencyEdge(
            source=source,
            target=target,
            candidate_targets=candidates,
            source_path=dependency.source_path,
            source_object=dependency.source_object,
            source_field=dependency.source_field,
            reference=dependency.reference,
            expected_type=dependency.expected_type,
            result=dependency.result,
            resolution_status=dependency.resolution_status or dependency.result,
            reason=dependency.reason,
        )
        edges.append(edge)
        outgoing[source].append(edge)
        if target is not None:
            incoming[target].append(edge)
    return JuniperDependencyGraph(
        edges=tuple(edges),
        by_source={key: tuple(value) for key, value in outgoing.items()},
        by_target={key: tuple(value) for key, value in incoming.items()},
    )


__all__ = [
    "JuniperDependencyEdge",
    "JuniperDependencyGraph",
    "build_juniper_dependency_graph",
    "dependency_source_identity",
    "dependency_target_identity",
]
