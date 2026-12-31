"""Run-scoped adapters for the authoritative FortiGate command evaluator."""

from __future__ import annotations

from collections.abc import Iterable
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field

from ..command_evaluator import CommandEvaluation, evaluate_commands
from ..nodes import ConfigNode, EditNode
from ..section_registry import get_section_spec


@dataclass(slots=True)
class CommandEvaluationCache:
    """Extraction-scoped cache for one parser node's primitive evaluation."""

    _values: dict[tuple[str, str, object], CommandEvaluation] = field(
        default_factory=dict,
    )
    _owners: dict[int, object] = field(default_factory=dict)

    def clear(self) -> None:
        """Drop extraction-scoped evaluations and their node owners."""
        self._values.clear()
        self._owners.clear()

    def get(self, kind: str, section_path: str, node: object):
        return self._values.get((kind, section_path, id(node)))

    def put(
        self,
        kind: str,
        section_path: str,
        node: object,
        evaluation: CommandEvaluation,
    ) -> CommandEvaluation:
        # Identity keys must remain valid even for temporary combined nodes.
        self._owners[id(node)] = node
        self._values[(kind, section_path, id(node))] = evaluation
        return evaluation

    def get_sequence(self, kind: str, section_path: str, cache_key: tuple[int, ...]):
        return self._values.get((kind, section_path, cache_key))

    def put_sequence(
        self,
        kind: str,
        section_path: str,
        cache_key: tuple[int, ...],
        evaluation: CommandEvaluation,
        owners: Iterable[object],
    ) -> CommandEvaluation:
        self._owners.update((id(node), node) for node in owners)
        self._values[(kind, section_path, cache_key)] = evaluation
        return evaluation


_ACTIVE_EVALUATION_CACHE: ContextVar[CommandEvaluationCache | None] = ContextVar(
    "fortigate_evaluation_cache",
    default=None,
)


@contextmanager
def use_evaluation_cache(cache: CommandEvaluationCache):
    token = _ACTIVE_EVALUATION_CACHE.set(cache)
    try:
        yield cache
    finally:
        _ACTIVE_EVALUATION_CACHE.reset(token)


def _evaluate_section_commands(
    section_path: str,
    commands,
) -> CommandEvaluation:
    """
    Evaluate commands using primitive field metadata from the section
    registry.

    The registry supplies only primitive source shapes. No FortiGate
    semantic interpretation occurs here.
    """

    spec = get_section_spec(section_path)

    if spec is None:
        return evaluate_commands(commands)

    return evaluate_commands(
        commands,
        list_fields=spec.list_fields,
        integer_fields=spec.integer_fields,
        integer_list_fields=spec.integer_list_fields,
        scalar_fields=spec.scalar_fields,
        declared_fields=spec.declared_fields,
    )


def evaluate_edit(
    section_path: str,
    edit: EditNode,
) -> CommandEvaluation:
    """
    Evaluate explicit commands attached to one `edit ... next` block.

    This function does not:
        - normalize source keys
        - construct source models
        - apply FortiOS defaults
        - resolve references
        - derive topology
        - perform validation
    """

    cache = _ACTIVE_EVALUATION_CACHE.get()
    if cache is None:
        return _evaluate_section_commands(section_path, edit.commands)

    cached = cache.get("edit", section_path, edit)
    if cached is not None:
        return cached
    return cache.put(
        "edit",
        section_path,
        edit,
        _evaluate_section_commands(section_path, edit.commands),
    )


def evaluate_edit_sequence(
    section_path: str,
    edits: Iterable[EditNode],
) -> CommandEvaluation:
    """Evaluate repeated edits to one keyed source object in source order."""

    edits = tuple(edits)
    if len(edits) == 1:
        return evaluate_edit(section_path, edits[0])
    cache = _ACTIVE_EVALUATION_CACHE.get()
    cache_key = tuple(id(edit) for edit in edits)
    if cache is not None:
        cached = cache.get_sequence("edit_seq", section_path, cache_key)
        if cached is not None:
            return cached
    result = _evaluate_section_commands(
        section_path, [command for edit in edits for command in edit.commands]
    )
    return (
        cache.put_sequence("edit_seq", section_path, cache_key, result, edits)
        if cache is not None
        else result
    )


def evaluate_config(
    section_path: str,
    config: ConfigNode,
) -> CommandEvaluation:
    """
    Evaluate explicit commands attached directly to one config block.

    This is required for FortiGate sections such as:

        config system sdwan
            set status enable
            ...
        end

    and:

        config vpn ssl settings
            set status enable
            ...
        end
    """

    cache = _ACTIVE_EVALUATION_CACHE.get()
    if cache is None:
        return _evaluate_section_commands(section_path, config.commands)

    cached = cache.get("config", section_path, config)
    if cached is not None:
        return cached
    return cache.put(
        "config",
        section_path,
        config,
        _evaluate_section_commands(section_path, config.commands),
    )
