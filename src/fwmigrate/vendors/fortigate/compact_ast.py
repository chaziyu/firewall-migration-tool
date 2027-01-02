"""Lazy Python access to the native FortiGate compact AST."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, TypeVar

from .nodes import CommandNode, CommentNode, UnknownCommandNode

_T = TypeVar("_T")


class _Storage:
    def __init__(self, native: Any, capsule: Any) -> None:
        self.native = native
        self.capsule = capsule
        self.released = False

    def check(self) -> None:
        if self.released:
            raise RuntimeError("Compact AST has been released")


def _active_cached(fn: Callable[[Any], _T]) -> property:
    """Cache materialized values while checking the shared native lifetime."""
    def get(self: Any) -> _T:
        self._storage.check()
        if fn.__name__ not in self._cache:
            self._cache[fn.__name__] = fn(self)
        return self._cache[fn.__name__]

    return property(get)


class _Node:
    def __init__(self, storage: _Storage, node_id: int) -> None:
        self._storage = storage
        self._id = node_id
        self._info: Any = None
        self._cache: dict[str, Any] = {}

    def _ensure_info(self) -> Any:
        self._storage.check()
        if self._info is None:
            getter = (self._storage.native.compact_get_edit_info if isinstance(self, CompactEditNode)
                      else self._storage.native.compact_get_config_info)
            self._info = getter(self._storage.capsule, self._id)
        return self._info

    @property
    def node_id(self) -> int:
        """Native ID, unique within this node kind and tree."""
        self._storage.check()
        return self._id

    @property
    def kind(self) -> str:
        self._storage.check()
        return "edit" if isinstance(self, CompactEditNode) else "config"

    @property
    def name(self) -> str:
        return self._ensure_info()[0]

    @property
    def start_line_number(self) -> int:
        return self._ensure_info()[1]

    @property
    def end_line_number(self) -> int:
        return self._ensure_info()[2]

    @_active_cached
    def commands(self) -> list[CommandNode | UnknownCommandNode]:
        edit = isinstance(self, CompactEditNode)
        if not edit and not self._ensure_info()[6]:
            return []
        return self._storage.native.compact_get_commands(
            self._storage.capsule, edit, self._id, CommandNode, UnknownCommandNode
        )

    @_active_cached
    def comments(self) -> list[CommentNode]:
        return self._storage.native.compact_get_comments(
            self._storage.capsule, isinstance(self, CompactEditNode), self._id, CommentNode
        )


class CompactEditNode(_Node):
    """Lazy view of an edit block."""

    @_active_cached
    def children(self) -> list[CompactConfigNode]:
        return [CompactConfigNode(self._storage, cid) for cid in self._ensure_info()[3]]


class CompactConfigNode(_Node):
    """Lazy view of a config block."""

    @_active_cached
    def edits(self) -> list[CompactEditNode]:
        return [CompactEditNode(self._storage, eid) for eid in self._ensure_info()[3]]

    @_active_cached
    def children(self) -> list[CompactConfigNode]:
        return [CompactConfigNode(self._storage, cid) for cid in self._ensure_info()[4]]


class CompactFortiGateTree:
    """Lazy tree whose views share the lifetime of its native storage."""

    def __init__(self, native: Any, capsule: Any) -> None:
        self._storage = _Storage(native, capsule)
        self._top_info = native.compact_get_top_info(capsule)
        self._cache: dict[str, Any] = {}

    @_active_cached
    def configs(self) -> list[CompactConfigNode]:
        return [CompactConfigNode(self._storage, cid) for cid in self._top_info[0]]

    @_active_cached
    def comments(self) -> list[CommentNode]:
        return [CommentNode(value=val, line_number=ln) for val, ln in self._top_info[1]]

    @_active_cached
    def unknown_commands(self) -> list[UnknownCommandNode]:
        return self._storage.native.compact_get_unknown_commands(self._storage.capsule, UnknownCommandNode)

    def section_paths(self) -> tuple[str, ...]:
        self._storage.check()
        return self._storage.native.compact_get_section_paths(self._storage.capsule)

    def indexed_section_count(self) -> int:
        self._storage.check()
        return int(self._storage.native.compact_get_index_count(self._storage.capsule))

    def iter_indexed_records(self, path: str | None = None, *, batch_size: int = 256):
        self._storage.check()
        if batch_size < 1:
            raise ValueError("batch_size must be positive")
        offset = 0
        read = (self._storage.native.compact_read_inventory if path is None
                else self._storage.native.compact_read_section)
        while True:
            rows = (read(self._storage.capsule, offset, batch_size) if path is None
                    else read(self._storage.capsule, path, offset, batch_size))
            if not rows:
                break
            for row in rows:
                config_id, source_path, cli_scope, vdom, parent_objects, cli_path = row
                yield (CompactConfigNode(self._storage, config_id), source_path,
                       cli_scope, vdom, parent_objects, cli_path)
            offset += len(rows)

    @property
    def has_top_level_unknown_commands(self) -> bool:
        self._storage.check()
        return bool(self._top_info[2])

    def memory_usage_bytes(self) -> int:
        if self._storage.released:
            return 0
        return int(self._storage.native.compact_memory_usage_bytes(self._storage.capsule))

    def __enter__(self) -> CompactFortiGateTree:
        self._storage.check()
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.release()

    def release(self) -> None:
        if self._storage.released:
            return
        self._storage.native.compact_release(self._storage.capsule)
        self._storage.released = True
        self._cache.clear()
        self._top_info = None

__all__ = ["CompactConfigNode", "CompactEditNode", "CompactFortiGateTree"]
