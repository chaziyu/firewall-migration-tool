"""Analysis-scoped Junos activation and configuration-group resolution."""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass

from ..activation import JunosActivationState
from ..group_resolver import resolve_group_commands
from ..group_syntax import is_group_command
from ..tokenizer import JunosCommand, JunosOperation


@dataclass(frozen=True)
class JunosResolutionResult:
    """Private resolved commands and activation state shared by derived views."""

    commands: tuple[JunosCommand, ...]
    inactive_paths: tuple[tuple[str, ...], ...]
    inactive_path_index: frozenset[tuple[str, ...]]
    requires_effective_evaluation: bool

    def is_inactive(self, path) -> bool:
        normalized = tuple(path)
        return any(normalized[:size] in self.inactive_path_index
                   for size in range(1, len(normalized) + 1))


def resolve_junos_configuration(source_commands=(), *, borrow_readonly: bool = False) -> JunosResolutionResult:
    """Resolve groups and activation once without mutating parser-owned commands."""
    source = tuple(source_commands)
    if not source:
        return JunosResolutionResult((), (), frozenset(), False)
    has_groups = False
    needs_evaluation = False
    for command in source:
        group = is_group_command(command.tokens[1:])
        has_groups |= group
        needs_evaluation |= (group or command.operation is not JunosOperation.SET or command.access_denied)

    if not has_groups:
        # No group resolver writes are needed. Activation mutates only its
        # directive records; never pass borrowed directives to that evaluator.
        if borrow_readonly:
            commands = tuple(deepcopy(command) if command.operation in
                             (JunosOperation.ACTIVATE, JunosOperation.DEACTIVATE)
                             else command for command in source)
        else:
            commands = tuple(deepcopy(list(source)))
        if not needs_evaluation:
            return JunosResolutionResult(commands, (), frozenset(), False)
        activation = JunosActivationState()
        activation.apply(commands)
        inactive_paths = tuple(tuple(path) for path in activation.inactive_paths)
        return JunosResolutionResult(commands, inactive_paths, frozenset(inactive_paths), True)

    commands = deepcopy(list(source))
    activation = JunosActivationState()
    activation.apply(commands)
    inactive_paths = tuple(tuple(path) for path in activation.inactive_paths)
    inactive_path_index = frozenset(inactive_paths)
    resolved = resolve_group_commands(
        commands, inactive_paths=inactive_paths, inactive_path_index=inactive_path_index,
    )
    return JunosResolutionResult(tuple(resolved), inactive_paths, inactive_path_index, needs_evaluation)
