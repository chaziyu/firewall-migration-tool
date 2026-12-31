"""Lightweight FortiGate command and comment records exposed to Python."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(slots=True)
class CommandNode:
    """One explicit CLI command, without vendor semantic interpretation."""

    operation: str
    key: str
    values: list[str] = field(default_factory=list)
    line_number: int | None = None


@dataclass(slots=True)
class UnknownCommandNode:
    """Unrecognized source syntax preserved as evidence."""

    keyword: str
    values: list[str] = field(default_factory=list)
    line_number: int | None = None


@dataclass(slots=True)
class CommentNode:
    """A source comment and its original line number."""

    value: str
    line_number: int | None = None
