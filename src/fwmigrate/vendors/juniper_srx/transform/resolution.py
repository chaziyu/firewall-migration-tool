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


def resolve_junos_configuration(source_commands=()) -> JunosResolutionResult:
    """Resolve groups and activation once without mutating parser-owned commands."""
    commands = deepcopy(list(source_commands))
    if not commands:
        return JunosResolutionResult((), (), frozenset(), False)
    requires_evaluation = any(
        command.operation is not JunosOperation.SET
        or command.access_denied
        or is_group_command(command.tokens[1:])
        for command in commands
    )
    activation = JunosActivationState()
    activation.apply(commands)
    inactive_paths = tuple(tuple(path) for path in activation.inactive_paths)
    inactive_path_index = frozenset(inactive_paths)
    resolved = resolve_group_commands(
        commands, inactive_paths=inactive_paths, inactive_path_index=inactive_path_index,
    )
    return JunosResolutionResult(tuple(resolved), inactive_paths, inactive_path_index, requires_evaluation)
