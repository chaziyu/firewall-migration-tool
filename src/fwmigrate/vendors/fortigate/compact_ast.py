"""Lazy Python adapter over _fortigate_native's compact C++17 AST capsule."""

from __future__ import annotations

from functools import cached_property
from typing import Any

from .nodes import CommandNode, CommentNode, UnknownCommandNode


class CompactEditNode:
    """Lazy EditNode proxy backed by a native CompactAST capsule."""

    def __init__(self, native: Any, capsule: Any, edit_id: int) -> None:
        self._native = native
        self._capsule = capsule
        self._edit_id = edit_id
        self._info: tuple[str, int, int, tuple[int, ...], tuple[int, ...]] | None = None

    def _ensure_info(self) -> tuple[str, int, int, tuple[int, ...], tuple[int, ...]]:
        if self._info is None:
            self._info = self._native.compact_get_edit_info(self._capsule, self._edit_id)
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

    @cached_property
    def commands(self) -> list[CommandNode | UnknownCommandNode]:
        return self._native.compact_get_commands(
            self._capsule, True, self._edit_id, CommandNode, UnknownCommandNode
        )

    @cached_property
    def children(self) -> list[CompactConfigNode]:
        child_ids = self._ensure_info()[3]
        return [CompactConfigNode(self._native, self._capsule, cid) for cid in child_ids]

    @cached_property
    def comments(self) -> list[CommentNode]:
        return []


class CompactConfigNode:
    """Lazy ConfigNode proxy backed by a native CompactAST capsule."""

    def __init__(self, native: Any, capsule: Any, config_id: int) -> None:
        self._native = native
        self._capsule = capsule
        self._config_id = config_id
        self._info: tuple[str, int, int, tuple[int, ...], tuple[int, ...], tuple[int, ...], bool] | None = None

    def _ensure_info(self) -> tuple[str, int, int, tuple[int, ...], tuple[int, ...], tuple[int, ...], bool]:
        if self._info is None:
            self._info = self._native.compact_get_config_info(self._capsule, self._config_id)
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

    @cached_property
    def commands(self) -> list[CommandNode | UnknownCommandNode]:
        if not self._ensure_info()[6]:
            return []
        return self._native.compact_get_commands(
            self._capsule, False, self._config_id, CommandNode, UnknownCommandNode
        )

    @cached_property
    def edits(self) -> list[CompactEditNode]:
        edit_ids = self._ensure_info()[3]
        return [CompactEditNode(self._native, self._capsule, eid) for eid in edit_ids]

    @cached_property
    def children(self) -> list[CompactConfigNode]:
        child_ids = self._ensure_info()[4]
        return [CompactConfigNode(self._native, self._capsule, cid) for cid in child_ids]

    @cached_property
    def comments(self) -> list[CommentNode]:
        return []


class CompactFortiGateTree:
    """Lazy FortiGateConfigTree adapter backed by a native CompactAST capsule."""

    def __init__(self, native: Any, capsule: Any) -> None:
        self._native = native
        self._capsule = capsule
        self._top_info = native.compact_get_top_info(capsule)
        self._released = False

    @cached_property
    def configs(self) -> list[CompactConfigNode]:
        return [CompactConfigNode(self._native, self._capsule, cid) for cid in self._top_info[0]]

    @cached_property
    def comments(self) -> list[CommentNode]:
        return [CommentNode(value=val, line_number=ln) for val, ln in self._top_info[1]]

    @cached_property
    def unknown_commands(self) -> list[UnknownCommandNode]:
        return []

    @property
    def has_top_level_unknown_commands(self) -> bool:
        # The compact AST preserves unknown command IDs even though this
        # adapter does not materialize their values.
        return bool(self._top_info[2])

    def memory_usage_bytes(self) -> int:
        if self._released:
            return 0
        return int(self._native.compact_memory_usage_bytes(self._capsule))

    def release(self) -> None:
        if self._released:
            return
        self._released = True
        self._native.compact_release(self._capsule)


__all__ = ["CompactConfigNode", "CompactEditNode", "CompactFortiGateTree"]
