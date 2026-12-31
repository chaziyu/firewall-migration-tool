"""Lazy Python access to the native FortiGate compact AST."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, TypeVar

from .nodes import CommandNode, CommentNode, ConfigNode, EditNode, FortiGateConfigTree, UnknownCommandNode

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

    @property
    def has_top_level_unknown_commands(self) -> bool:
        self._storage.check()
        return bool(self._top_info[2])

    def memory_usage_bytes(self) -> int:
        if self._storage.released:
            return 0
        return int(self._storage.native.compact_memory_usage_bytes(self._storage.capsule))

    def release(self) -> None:
        if self._storage.released:
            return
        self._storage.native.compact_release(self._storage.capsule)
        self._storage.released = True
        self._cache.clear()
        self._top_info = None

    def materialize(self) -> FortiGateConfigTree:
        """Copy the structural tree into independent Python nodes."""
        self._storage.check()
        root = FortiGateConfigTree(comments=list(self.comments), unknown_commands=list(self.unknown_commands))
        native, capsule = self._storage.native, self._storage.capsule
        pending: list[tuple[bool, int, list[Any]]] = [
            (False, cid, root.configs) for cid in reversed(self._top_info[0])
        ]
        while pending:
            edit, node_id, target = pending.pop()
            info = (native.compact_get_edit_info if edit else native.compact_get_config_info)(capsule, node_id)
            name, start, end = info[:3]
            comment_ids = info[4] if edit else info[5]
            commands = (native.compact_get_commands(capsule, edit, node_id, CommandNode, UnknownCommandNode)
                        if edit or info[6] else [])
            comments = native.compact_get_comments(capsule, edit, node_id, CommentNode) if comment_ids else []
            if edit:
                result = EditNode(name, commands=commands, comments=comments,
                                  start_line_number=start, end_line_number=end)
                children = info[3]
            else:
                result = ConfigNode(name, commands=commands, comments=comments,
                                    start_line_number=start, end_line_number=end)
                pending.extend((True, eid, result.edits) for eid in reversed(info[3]))
                children = info[4]
            target.append(result)
            pending.extend((False, cid, result.children) for cid in reversed(children))
        return root


__all__ = ["CompactConfigNode", "CompactEditNode", "CompactFortiGateTree"]
