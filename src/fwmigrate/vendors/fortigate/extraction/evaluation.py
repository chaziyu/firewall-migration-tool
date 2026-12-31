"""Evaluate native node sequences within an extraction-scoped cache."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from itertools import chain

from ..command_evaluator import CommandEvaluation, evaluate_commands
from ..compact_ast import CompactConfigNode, CompactEditNode
from ..section_registry import get_section_spec

EvaluationCache = dict[tuple[str, tuple[tuple[str, int], ...]], CommandEvaluation]
_ACTIVE_CACHE: ContextVar[EvaluationCache | None] = ContextVar("fortigate_evaluation_cache", default=None)


@contextmanager
def use_evaluation_cache(cache: EvaluationCache) -> Iterator[EvaluationCache]:
    """Bind a cache to one tree's extraction, including nested and concurrent runs."""
    token = _ACTIVE_CACHE.set(cache)
    try:
        yield cache
    finally:
        _ACTIVE_CACHE.reset(token)


def evaluate_nodes(
    section_path: str, nodes: Iterable[CompactConfigNode | CompactEditNode],
) -> CommandEvaluation:
    """Evaluate commands from source blocks in order without copying their sequence."""
    nodes = tuple(nodes)
    cache = _ACTIVE_CACHE.get()
    key = (section_path, tuple((node.kind, node.node_id) for node in nodes)) if cache is not None else None
    if cache is not None and key in cache:
        return cache[key]
    spec = get_section_spec(section_path)
    result = evaluate_commands(chain.from_iterable(node.commands for node in nodes), spec.fields if spec else None)
    if cache is not None and key is not None:
        cache[key] = result
    return result
