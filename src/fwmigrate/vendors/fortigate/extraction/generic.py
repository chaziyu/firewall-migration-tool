"""Extraction for sections with a direct source-to-model mapping."""

from __future__ import annotations

from ..command_evaluator import FieldShape
from .common import (
    iter_grouped_section_edits,
    iter_section_configs,
    iter_section_edits,
    source_model_kwargs,
)
from .evaluation import evaluate_nodes
from .primitives import _has_config_evidence, assign_numeric_id
from .schema import SectionSpec, infer_shape
from .section_index import SectionIndex


def extract_section(index: SectionIndex, config, spec: SectionSpec) -> None:
    """Construct direct edit-based objects in source order."""
    model = spec.model
    if model is None:
        raise ValueError(f"Missing model or identity: {spec.path}")
    domain, collection = spec.destination
    target = getattr(config, domain)
    destination = getattr(target, collection)
    if spec.mode == "config":
        if spec.destination_policy == "tuple":
            destination = list(destination)
        for source in iter_section_configs(index, spec.path):
            if spec.skip_empty and not _has_config_evidence(source.config):
                continue
            values = source_model_kwargs(
                evaluate_nodes(spec.path, (source.config,)),
                model_type=model,
                vdom=source.vdom if "vdom" in model.model_fields else None,
                source_scope=source.source_scope,
                source_parents=source.parent_objects,
                field_map=spec.field_map,
            )
            values.update(spec.fixed_fields)
            destination.append(model(**values))
        if spec.destination_policy == "tuple":
            setattr(target, collection, tuple(destination))
        return
    if spec.identity is None:
        raise ValueError(f"Missing edit identity: {spec.path}")
    if spec.merge_repeated:
        objects = iter_grouped_section_edits(index, spec.path)
    else:
        objects = (
            (source, (source.edit,)) for source in iter_section_edits(index, spec.path)
        )
    identity_shape = infer_shape(model.model_fields[spec.identity].annotation)
    for source, nodes in objects:
        values = source_model_kwargs(
            evaluate_nodes(spec.path, nodes),
            model_type=model,
            vdom=source.vdom if "vdom" in model.model_fields else None,
            source_scope=source.source_scope,
            source_parents=source.parent_objects,
            source_key=source.edit.name,
            field_map=spec.field_map,
            secret_flags=spec.secret_flags,
            review_keys=spec.review_keys,
        )
        if identity_shape is FieldShape.INTEGER:
            assign_numeric_id(values, source.edit.name, spec.identity)
        else:
            values[spec.identity] = source.edit.name
        values.update(spec.fixed_fields)
        destination.append(model(**values))
