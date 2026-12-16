"""Shared CSR reference graph and traversal engine with native C++17 acceleration and Python fallback."""

from __future__ import annotations

from collections import deque
from collections.abc import Callable, Iterable, Sequence
import sys
import threading
from typing import Any
import weakref

from fwmigrate.native_runtime import load_extension


class _PyReferenceGraph:
    """Pure-Python fallback implementing the same semantics as _reference_graph_native."""

    __slots__ = (
        "nodes",
        "edges",
        "fwd",
        "rev",
        "_estimated_bytes",
    )

    def __init__(
        self,
        nodes: Sequence[str | tuple[Any, ...]],
        edges: Sequence[tuple[Any, ...]],
    ) -> None:
        intern = sys.intern
        self.nodes: dict[str, tuple[str, str, str, bool]] = {}
        self.edges: list[tuple[str, str, str, str, str]] = []
        self.fwd: dict[str, list[int]] = {}
        self.rev: dict[str, list[int]] = {}

        for item in nodes:
            if isinstance(item, str):
                oid = intern(item)
                self.nodes[oid] = ("", "", "", True)
            else:
                oid = intern(str(item[0]))
                scope = intern(str(item[1])) if len(item) >= 2 and item[1] is not None else ""
                kind = intern(str(item[2])) if len(item) >= 3 and item[2] is not None else ""
                name = intern(str(item[3])) if len(item) >= 4 and item[3] is not None else ""
                resolved = bool(item[4]) if len(item) >= 5 else True
                self.nodes[oid] = (scope, kind, name, resolved)
            self.fwd.setdefault(oid, [])
            self.rev.setdefault(oid, [])

        for edge in edges:
            src = intern(str(edge[0]))
            dst = intern(str(edge[1]))
            etype = intern(str(edge[2])) if len(edge) >= 3 and edge[2] is not None else ""
            field = intern(str(edge[3])) if len(edge) >= 4 and edge[3] is not None else ""
            status = intern(str(edge[4])) if len(edge) >= 5 and edge[4] is not None else ""
            if src not in self.nodes:
                self.nodes[src] = ("", "", "", False)
                self.fwd[src] = []
                self.rev[src] = []
            if dst not in self.nodes:
                self.nodes[dst] = ("", "", "", False)
                self.fwd[dst] = []
                self.rev[dst] = []
            idx = len(self.edges)
            self.edges.append((src, dst, etype, field, status))
            self.fwd[src].append(idx)
            self.rev[dst].append(idx)

        self._estimated_bytes = (
            sys.getsizeof(self)
            + sys.getsizeof(self.nodes)
            + sys.getsizeof(self.edges)
            + sys.getsizeof(self.fwd)
            + sys.getsizeof(self.rev)
            + len(self.nodes) * 192
            + len(self.edges) * 128
        )

    def get_references(self, object_ids: Sequence[str]) -> list[list[tuple[str, str, str, str]]]:
        edges = self.edges
        fwd = self.fwd
        return [
            [(edges[i][1], edges[i][2], edges[i][3], edges[i][4]) for i in fwd.get(oid, ())]
            for oid in object_ids
        ]

    def get_reverse_references(self, object_ids: Sequence[str]) -> list[list[tuple[str, str, str, str]]]:
        edges = self.edges
        rev = self.rev
        return [
            [(edges[i][0], edges[i][2], edges[i][3], edges[i][4]) for i in rev.get(oid, ())]
            for oid in object_ids
        ]

    def get_dependencies(
        self,
        object_ids: Sequence[str],
        *,
        direction: str = "forward",
        edge_types: Sequence[str] | None = None,
    ) -> list[list[str]]:
        if direction not in {"forward", "reverse"}:
            raise ValueError("direction must be 'forward' or 'reverse'")
        forward = direction == "forward"
        adj = self.fwd if forward else self.rev
        edges = self.edges
        allowed = set(edge_types) if edge_types is not None else None
        out: list[list[str]] = []
        for seed in object_ids:
            if seed not in self.nodes:
                out.append([])
                continue
            visited = {seed}
            queue = deque([seed])
            found: list[str] = []
            while queue:
                curr = queue.popleft()
                for edge_idx in adj.get(curr, ()):
                    edge = edges[edge_idx]
                    if allowed is not None and edge[2] not in allowed:
                        continue
                    nxt = edge[1] if forward else edge[0]
                    if nxt not in visited:
                        visited.add(nxt)
                        queue.append(nxt)
                        found.append(nxt)
            out.append(found)
        return out

    def detect_cycles(self, *, edge_types: Sequence[str] | None = None) -> list[list[str]]:
        allowed = set(edge_types) if edge_types is not None else None
        index_map: dict[str, int] = {}
        lowlink: dict[str, int] = {}
        on_stack: set[str] = set()
        tarjan_stack: list[str] = []
        cycles: list[list[str]] = []
        next_idx = 0
        edges = self.edges
        fwd = self.fwd

        for root in self.nodes:
            if root in index_map:
                continue
            index_map[root] = lowlink[root] = next_idx
            next_idx += 1
            tarjan_stack.append(root)
            on_stack.add(root)
            call_stack: list[list[Any]] = [[root, 0]]

            while call_stack:
                frame = call_stack[-1]
                u = frame[0]
                adj_list = fwd[u]
                if frame[1] < len(adj_list):
                    edge = edges[adj_list[frame[1]]]
                    frame[1] += 1
                    if allowed is not None and edge[2] not in allowed:
                        continue
                    v = edge[1]
                    if v not in index_map:
                        index_map[v] = lowlink[v] = next_idx
                        next_idx += 1
                        tarjan_stack.append(v)
                        on_stack.add(v)
                        call_stack.append([v, 0])
                    elif v in on_stack and index_map[v] < lowlink[u]:
                        lowlink[u] = index_map[v]
                else:
                    if lowlink[u] == index_map[u]:
                        scc: list[str] = []
                        while True:
                            w = tarjan_stack.pop()
                            on_stack.remove(w)
                            scc.append(w)
                            if w == u:
                                break
                        if len(scc) > 1:
                            scc.reverse()
                            cycles.append(scc)
                        else:
                            single = scc[0]
                            for edge_idx in fwd[single]:
                                edge = edges[edge_idx]
                                if allowed is not None and edge[2] not in allowed:
                                    continue
                                if edge[1] == single:
                                    cycles.append(scc)
                                    break
                    call_stack.pop()
                    if call_stack:
                        parent = call_stack[-1][0]
                        if lowlink[u] < lowlink[parent]:
                            lowlink[parent] = lowlink[u]
        return cycles

    def memory_usage_bytes(self) -> int:
        return self._estimated_bytes


class ReferenceGraphIndex:
    """Immutable session-scoped reference graph supporting native C++ CSR or Python fallback."""

    __slots__ = ("_native", "_handle", "__weakref__")

    def __init__(self, native_module: Any | None, handle: Any) -> None:
        self._native = native_module
        self._handle = handle

    @classmethod
    def build(
        cls,
        nodes: Iterable[str | tuple[Any, ...]],
        edges: Iterable[tuple[Any, ...]],
    ) -> ReferenceGraphIndex:
        node_list = nodes if isinstance(nodes, (list, tuple)) else list(nodes)
        edge_list = edges if isinstance(edges, (list, tuple)) else list(edges)
        native = load_extension(
            "fwmigrate.analysis.objects._reference_graph_native",
            feature="reference_graph",
        )
        if native is not None:
            handle = native.build_graph(node_list, edge_list)
            return cls(native, handle)
        return cls(None, _PyReferenceGraph(node_list, edge_list))

    @property
    def is_native(self) -> bool:
        return self._native is not None

    def get_references(self, object_ids: Sequence[str]) -> list[list[tuple[str, str, str, str]]]:
        if self._native is not None:
            return self._native.get_references(self._handle, object_ids)
        return self._handle.get_references(object_ids)

    def get_reverse_references(self, object_ids: Sequence[str]) -> list[list[tuple[str, str, str, str]]]:
        if self._native is not None:
            return self._native.get_reverse_references(self._handle, object_ids)
        return self._handle.get_reverse_references(object_ids)

    def get_dependencies(
        self,
        object_ids: Sequence[str],
        *,
        direction: str = "forward",
        edge_types: Sequence[str] | None = None,
    ) -> list[list[str]]:
        if self._native is not None:
            return self._native.get_dependencies(
                self._handle,
                object_ids,
                direction=direction,
                edge_types=edge_types,
            )
        return self._handle.get_dependencies(
            object_ids,
            direction=direction,
            edge_types=edge_types,
        )

    def detect_cycles(self, *, edge_types: Sequence[str] | None = None) -> list[list[str]]:
        if self._native is not None:
            return self._native.detect_cycles(self._handle, edge_types=edge_types)
        return self._handle.detect_cycles(edge_types=edge_types)

    def memory_usage_bytes(self) -> int:
        if self._native is not None:
            return int(self._native.memory_usage_bytes(self._handle))
        return int(self._handle.memory_usage_bytes())

    def __sizeof__(self) -> int:
        return super().__sizeof__() + self.memory_usage_bytes()


def build_graph(
    nodes: Iterable[str | tuple[Any, ...]],
    edges: Iterable[tuple[Any, ...]],
) -> ReferenceGraphIndex:
    return ReferenceGraphIndex.build(nodes, edges)


class WeakConfigGraphCache:
    """Thread-safe, leak-free graph cache keyed by config identity (works on unhashable models)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._entries: dict[int, tuple[weakref.ref[Any], ReferenceGraphIndex]] = {}

    def get_or_build(
        self,
        config: Any,
        builder: Callable[[], ReferenceGraphIndex],
    ) -> ReferenceGraphIndex:
        key = id(config)
        with self._lock:
            entry = self._entries.get(key)
            if entry is not None and entry[0]() is config:
                return entry[1]
        graph = builder()
        with self._lock:
            entry = self._entries.get(key)
            if entry is not None and entry[0]() is config:
                return entry[1]

            def _cleanup(_ref: weakref.ref[Any], k: int = key) -> None:
                with self._lock:
                    cur = self._entries.get(k)
                    if cur is not None and cur[0] is _ref:
                        self._entries.pop(k, None)

            self._entries[key] = (weakref.ref(config, _cleanup), graph)
            return graph


__all__ = ["ReferenceGraphIndex", "WeakConfigGraphCache", "build_graph"]
