"""Shared CSR reference graph and traversal engine backed by _reference_graph_native."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
import threading
from typing import Any
import weakref

from fwmigrate.native_runtime import load_extension


class ReferenceGraphIndex:
    """Immutable session-scoped reference graph backed by the native C++ CSR engine."""

    __slots__ = ("_native", "_handle", "__weakref__")

    def __init__(self, native_module: Any, handle: Any) -> None:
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
        native = load_extension("fwmigrate.analysis.objects._reference_graph_native")
        if native is None:
            raise ImportError(
                "Required native extension fwmigrate.analysis.objects._reference_graph_native is unavailable."
            )
        return cls(native, native.build_graph(node_list, edge_list))

    def get_references(self, object_ids: Sequence[str]) -> list[list[tuple[str, str, str, str]]]:
        return self._native.get_references(self._handle, object_ids)

    def get_reverse_references(self, object_ids: Sequence[str]) -> list[list[tuple[str, str, str, str]]]:
        return self._native.get_reverse_references(self._handle, object_ids)

    def get_dependencies(
        self,
        object_ids: Sequence[str],
        *,
        direction: str = "forward",
        edge_types: Sequence[str] | None = None,
    ) -> list[list[str]]:
        return self._native.get_dependencies(
            self._handle,
            object_ids,
            direction=direction,
            edge_types=edge_types,
        )

    def detect_cycles(self, *, edge_types: Sequence[str] | None = None) -> list[list[str]]:
        return self._native.detect_cycles(self._handle, edge_types=edge_types)

    def memory_usage_bytes(self) -> int:
        return int(self._native.memory_usage_bytes(self._handle))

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
