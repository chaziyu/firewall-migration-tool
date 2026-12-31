"""Reduce explicit FortiGate commands in source order."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from .nodes import CommandNode, UnknownCommandNode


class FieldShape(Enum):
    SCALAR = "scalar"
    LIST = "list"
    INTEGER = "integer"
    INTEGER_LIST = "integer_list"


@dataclass(frozen=True, slots=True)
class CommandEvaluation:
    """Effective primitive values and evidence of unsupported source commands."""

    values: dict[str, Any] = field(default_factory=dict)
    explicit_fields: set[str] = field(default_factory=set)
    unset_fields: set[str] = field(default_factory=set)
    untyped_values: dict[str, Any] = field(default_factory=dict)


def _raw_value(values: list[str], *, scalar: bool = False) -> Any:
    if not values:
        return True
    if len(values) == 1:
        return values[0]
    return " ".join(values) if scalar else list(values)


def _append_values(current: Any, values: list[Any]) -> list[Any]:
    if current is None:
        return list(values)
    if isinstance(current, list):
        return [*current, *values]
    return [current, *values]


def _record_evidence(evidence: dict[str, Any], key: str, value: Any) -> None:
    if key not in evidence:
        evidence[key] = value
        return
    current = evidence[key]
    if not isinstance(current, list):
        current = [current]
    evidence[key] = [*current, *value] if isinstance(value, list) else [*current, value]


def _convert_value(values: list[Any], shape: FieldShape) -> Any:
    if shape is FieldShape.LIST:
        return list(values)
    if shape is FieldShape.INTEGER_LIST:
        return [int(value) for value in values]
    if shape is FieldShape.INTEGER:
        if len(values) != 1:
            raise ValueError("Expected one integer")
        return int(values[0])
    return _raw_value(values, scalar=True)


def evaluate_commands(
    commands: Iterable[CommandNode | UnknownCommandNode],
    fields: Mapping[str, FieldShape] | None = None,
) -> CommandEvaluation:
    """Apply explicit source operations without interpreting vendor semantics."""
    fields = fields or {}
    values: dict[str, Any] = {}
    explicit: set[str] = set()
    unset: set[str] = set()
    evidence: dict[str, Any] = {}

    for command in commands:
        if isinstance(command, UnknownCommandNode):
            _record_evidence(evidence, f"unknown_command:{command.keyword}", list(command.values))
            continue

        key = command.key
        operation = command.operation.lower()
        args = command.values
        invalid_key = f"unparsed_{key}"
        if operation == "unset":
            values.pop(key, None)
            evidence.pop(key, None)
            evidence.pop(invalid_key, None)
            explicit.discard(key)
            unset.add(key)
            continue
        if operation not in {"set", "append"}:
            _record_evidence(evidence, f"unsupported_operation:{operation}:{key}", list(args) if args else True)
            continue

        shape = fields.get(key)
        if operation == "append" and shape in {FieldShape.SCALAR, FieldShape.INTEGER}:
            _record_evidence(evidence, f"unsupported_append_{key}", list(args) if args else True)
            continue

        if shape is None:
            evidence[key] = (_raw_value(args) if operation == "set"
                             else _append_values(evidence.get(key), args))
            unset.discard(key)
            continue

        raw: list[Any] = list(args)
        if operation == "append":
            previous = (evidence.get(invalid_key, values.get(key, []))
                        if shape is FieldShape.INTEGER_LIST else values.get(key))
            raw = _append_values(previous, raw)
        try:
            value = _convert_value(raw, shape)
        except (TypeError, ValueError):
            values.pop(key, None)
            explicit.discard(key)
            unset.discard(key)
            if shape is FieldShape.INTEGER_LIST:
                evidence[invalid_key] = raw
            else:
                invalid = _raw_value(raw) if len(raw) != 1 else raw[0]
                _record_evidence(evidence, invalid_key, invalid)
            continue

        values[key] = value
        if shape in {FieldShape.INTEGER, FieldShape.INTEGER_LIST}:
            evidence.pop(invalid_key, None)
        explicit.add(key)
        unset.discard(key)

    return CommandEvaluation(values, explicit, unset, evidence)
