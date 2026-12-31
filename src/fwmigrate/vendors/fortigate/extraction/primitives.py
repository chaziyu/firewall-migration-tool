"""Shared construction patterns for explicit FortiGate source objects."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any, Literal, TypeVar

from pydantic import BaseModel

from ..compact_ast import CompactConfigNode, CompactEditNode
from ..nodes import CommandNode
from .common import (
    iter_grouped_section_edits,
    iter_section_configs,
    source_model_kwargs,
)
from .evaluation import evaluate_nodes
from .section_index import SectionIndex

_Model = TypeVar("_Model", bound=BaseModel)


def extract_numbered_children(
    edits: Iterable[CompactEditNode], path: str, model_type: type[_Model],
) -> list[_Model]:
    """Extract ordered child edits without grouping or changing parent ownership."""
    result = []
    for edit in edits:
        values = source_model_kwargs(
            evaluate_nodes(path, (edit,)), model_type=model_type,
        )
        assign_numeric_id(values, edit.name)
        result.append(model_type(**values))
    return result


def assign_numeric_id(
    values: dict[str, Any],
    raw_name: str,
    field_name: str = "id",
    *,
    set_source_key: bool = True,
) -> None:
    """Preserve the original identifier and report malformed numeric identities."""
    if set_source_key:
        values["source_key"] = raw_name
    try:
        values[field_name] = int(raw_name)
    except ValueError:
        values[field_name] = None
        values["raw_extra"][f"unparsed_{field_name}"] = raw_name


def extract_named_or_numbered_edits(
    index: SectionIndex,
    config: BaseModel,
    path: str,
    destination: str,
    model_type: type[BaseModel],
    *,
    numeric_id: bool = False,
    id_field: str = "name",
    field_map: Mapping[str, str] | None = None,
    secret_flags: Mapping[str, str] | None = None,
) -> None:
    """Construct grouped source objects in first-occurrence order."""
    for source, edits in iter_grouped_section_edits(index, path):
        evaluation = evaluate_nodes(path, edits)
        values = source_model_kwargs(
            evaluation,
            model_type=model_type,
            vdom=source.vdom if "vdom" in model_type.model_fields else None,
            source_scope=source.source_scope,
            source_parents=source.parent_objects,
            source_key=source.edit.name,
            field_map=field_map,
            secret_flags=secret_flags,
        )
        if numeric_id:
            assign_numeric_id(
                values, source.edit.name, id_field if id_field != "name" else "id"
            )
        elif id_field in model_type.model_fields:
            values[id_field] = source.edit.name
        getattr(config, destination).append(model_type(**values))


def _has_config_evidence(node: CompactConfigNode) -> bool:
    """Include explicit commands, edits and nested evidence in empty-section checks."""
    return bool(
        node.commands
        or node.edits
        or any(_has_config_evidence(child) for child in node.children)
    )


def extract_settings(
    index: SectionIndex,
    config: BaseModel,
    path: str,
    destination: str,
    model_type: type[BaseModel],
    *,
    field_map: Mapping[str, str] | None = None,
    fixed_fields: Mapping[str, Any] | None = None,
    skip_empty: bool = False,
    destination_policy: Literal["list", "tuple"] = "list",
) -> None:
    """Extract scoped settings with the destination's explicit collection policy."""
    if fixed_fields and not fixed_fields.keys() <= model_type.model_fields.keys():
        raise ValueError("Fixed settings fields must belong to the destination model")
    items = (
        list(getattr(config, destination)) if destination_policy == "tuple" else None
    )
    for source in iter_section_configs(index, path):
        if skip_empty and not _has_config_evidence(source.config):
            continue
        evaluation = evaluate_nodes(path, (source.config,))
        values = source_model_kwargs(
            evaluation,
            model_type=model_type,
            vdom=source.vdom if "vdom" in model_type.model_fields else None,
            source_scope=source.source_scope,
            source_parents=source.parent_objects,
            field_map=field_map,
        )
        if fixed_fields:
            values.update(fixed_fields)
        target = items if items is not None else getattr(config, destination)
        target.append(model_type(**values))
    if items is not None:
        setattr(config, destination, tuple(items))


def secret_presence(commands: Iterable[CommandNode], keys: Iterable[str]) -> dict[str, bool | None]:
    """Track ordered secret presence without retaining secret values."""
    state: dict[str, bool | None] = dict.fromkeys(keys)
    for command in commands:
        if isinstance(command, CommandNode) and command.key in state:
            if command.operation.lower() in {"set", "append"}:
                state[command.key] = True
            elif command.operation.lower() == "unset":
                state[command.key] = False
    return state


def secret_present(node: CompactEditNode | CompactConfigNode, key: str) -> bool:
    """Return whether the last explicit operation configured a secret."""
    return bool(secret_presence(node.commands, (key,))[key])
