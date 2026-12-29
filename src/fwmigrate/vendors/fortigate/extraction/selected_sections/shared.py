"""FortiGate selected section extractors (shared)."""

from __future__ import annotations

from typing import TYPE_CHECKING

from ...model._collections import COLLECTION_DOMAINS, collection_at
from ...nodes import CommandNode, ConfigNode
from ..common import (
    evaluate_config,
    evaluate_edit_sequence,
    iter_grouped_section_edits,
    iter_section_configs,
    source_model_kwargs,
)

if TYPE_CHECKING:
    pass



def _assign_numeric_id(values, raw_name: str, field_name: str = "id") -> None:
    values["source_key"] = raw_name
    try:
        values[field_name] = int(raw_name)
    except ValueError:
        values[field_name] = None
        values["raw_extra"][f"unparsed_{field_name}"] = raw_name

def _simple_edits(tree, config, path, destination, model_type, *, numeric_id=False, id_field: str = "name", field_map=None):
    for source, edits in iter_grouped_section_edits(tree, path):
        evaluation = evaluate_edit_sequence(path, edits)
        values = source_model_kwargs(
            evaluation, model_type=model_type,
            vdom=source.vdom if "vdom" in model_type.model_fields else None,
            source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name,
            field_map=field_map,
        )
        if numeric_id:
            _assign_numeric_id(values, source.edit.name, id_field if id_field != "name" else "id")
        elif id_field in model_type.model_fields:
            values[id_field] = source.edit.name
        collection_at(config, (COLLECTION_DOMAINS[destination], destination)).append(model_type(**values))

def _has_config_evidence(node: ConfigNode) -> bool:
    """Distinguish an empty CLI container from explicit configuration evidence.

    Named edits are identities even without set commands. Unset, unknown and
    malformed commands count as evidence; source capture remains independent.
    """
    return bool(node.commands or node.edits or any(_has_config_evidence(child) for child in node.children))


def _extract_config_settings(tree, config, path, destination, model_type, *, field_map=None, skip_empty=False):
    for source in iter_section_configs(tree, path):
        if skip_empty and not _has_config_evidence(source.config):
            continue
        evaluation = evaluate_config(path, source.config)
        values = source_model_kwargs(
            evaluation, model_type=model_type,
            vdom=source.vdom if "vdom" in model_type.model_fields else None,
            source_scope=source.source_scope, source_parents=source.parent_objects,
            field_map=field_map,
        )
        collection_at(config, (COLLECTION_DOMAINS[destination], destination)).append(model_type(**values))

def _extract_tuple_config_settings(tree, config, path, destination, model_type, *, field_map=None):
    items = list(collection_at(config, (COLLECTION_DOMAINS[destination], destination)))
    for source in iter_section_configs(tree, path):
        evaluation = evaluate_config(path, source.config)
        values = source_model_kwargs(
            evaluation, model_type=model_type,
            vdom=source.vdom if "vdom" in model_type.model_fields else None,
            source_scope=source.source_scope, source_parents=source.parent_objects,
            field_map=field_map,
        )
        items.append(model_type(**values))
    setattr(getattr(config, COLLECTION_DOMAINS[destination]), destination, tuple(items))

def _secret_present(node, key: str) -> bool:
    present = False
    for command in node.commands:
        if isinstance(command, CommandNode) and command.key == key:
            if command.operation.lower() in {"set", "append"}:
                present = True
            elif command.operation.lower() == "unset":
                present = False
    return present
