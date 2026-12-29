"""Immutable extraction ownership and typed coverage descriptors."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from inspect import signature
from typing import Any, get_args, get_origin

from pydantic import BaseModel

from ..model.config import FortiGateConfig


@dataclass(frozen=True, slots=True)
class TypedSourceSpec:
    """One projection using root source scope and native source-key identity.

    Nested fields are projection-only and never execute a second extraction.
    Parent selectors may be absent for anonymous settings containers.
    """

    source_path: str
    config_path: tuple[str, str]
    nested_fields: tuple[str, ...] = ()
    parent_fields: tuple[str | None, ...] = ()
    object_field: str | None = "name"
    filter_field: str | None = None
    filter_value: Any = None
    child_filter_field: str | None = None
    child_filter_value: Any = None
    inventory_order: int = -1


@dataclass(frozen=True, slots=True)
class ExtractionBinding:
    """One executable owner with its ordered invocations and coverage projections."""

    binding_id: str
    order: int
    domain: str
    handler: Callable[..., None]
    projections: tuple[TypedSourceSpec, ...]
    invocations: tuple[tuple[str, ...], ...] = ((),)
    extended: bool = False
    multi_projection_paths: tuple[tuple[str, str], ...] = ()

    @property
    def source_paths(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(spec.source_path for spec in self.projections))

    def execute(self, index, config: FortiGateConfig) -> None:
        destination = getattr(config, self.domain)
        for arguments in self.invocations:
            self.handler(index, destination, *arguments)


def _models(annotation) -> set[type[BaseModel]]:
    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        return {annotation}
    return set().union(*(_models(arg) for arg in get_args(annotation)))


def _mapping(annotation) -> bool:
    return get_origin(annotation) is dict or any(_mapping(arg) for arg in get_args(annotation))


def _validate_projection(spec: TypedSourceSpec, domain: str) -> None:
    if spec.config_path[0] != domain or domain not in FortiGateConfig.model_fields:
        raise ValueError(f"Invalid destination domain for {spec.source_path}")
    models = _models(FortiGateConfig.model_fields[domain].annotation)
    collection = spec.config_path[1]
    if not any(collection in model.model_fields for model in models):
        raise ValueError(f"Invalid collection {spec.config_path}")
    models = set().union(
        *(_models(model.model_fields[collection].annotation) for model in models if collection in model.model_fields)
    )
    if spec.filter_field and not any(spec.filter_field in model.model_fields for model in models):
        raise ValueError(f"Invalid root filter for {spec.source_path}")
    if spec.filter_field == "address_family" and spec.filter_value not in {"ipv4", "ipv6"}:
        raise ValueError(f"Invalid address family for {spec.source_path}")
    if len(spec.parent_fields) > len(spec.nested_fields):
        raise ValueError(f"Invalid parent selectors for {spec.source_path}")
    mapping_leaf = False
    for position, field in enumerate(spec.nested_fields):
        parent_field = spec.parent_fields[position] if position < len(spec.parent_fields) else None
        if parent_field and not any(parent_field in model.model_fields for model in models):
            raise ValueError(f"Invalid parent selector for {spec.source_path}")
        fields = [model.model_fields[field] for model in models if field in model.model_fields]
        if not fields:
            raise ValueError(f"Invalid nested destination for {spec.source_path}: {field}")
        mapping_leaf = any(_mapping(field_info.annotation) for field_info in fields)
        models = set().union(*(_models(field_info.annotation) for field_info in fields))
    for selector in (spec.object_field, spec.child_filter_field):
        if selector and not mapping_leaf and not any(selector in model.model_fields for model in models):
            raise ValueError(f"Invalid selector {selector} for {spec.source_path}")


def validate_bindings(
    bindings: Sequence[ExtractionBinding],
    primitive_paths: Mapping[str, object],
    source_only_paths: frozenset[str] = frozenset(),
) -> None:
    """Reject ambiguous ownership and invalid projections at catalogue creation."""
    ids, orders, paths, projection_orders = set(), set(), {}, set()
    for binding in bindings:
        if binding.binding_id in ids or binding.order in orders:
            raise ValueError(f"Duplicate binding ID or order: {binding.binding_id}")
        ids.add(binding.binding_id)
        orders.add(binding.order)
        if not callable(binding.handler) or not binding.invocations or not binding.projections:
            raise ValueError(f"Incomplete binding: {binding.binding_id}")
        if len(set(binding.invocations)) != len(binding.invocations):
            raise ValueError(f"Duplicate invocation: {binding.binding_id}")
        handler_signature = signature(binding.handler)
        for arguments in binding.invocations:
            try:
                handler_signature.bind(None, None, *arguments)
            except TypeError as error:
                raise ValueError(f"Invalid invocation: {binding.binding_id}") from error
        declared_multi = dict(binding.multi_projection_paths)
        if len(declared_multi) != len(binding.multi_projection_paths) or not all(declared_multi.values()):
            raise ValueError(f"Invalid multi-projection declaration: {binding.binding_id}")
        local: dict[str, list[TypedSourceSpec]] = {}
        for spec in binding.projections:
            if spec.source_path in paths and paths[spec.source_path] != binding.binding_id:
                raise ValueError(f"Duplicate source ownership: {spec.source_path}")
            if spec.source_path in source_only_paths:
                raise ValueError(f"Duplicate source ownership: {spec.source_path}")
            previous = local.setdefault(spec.source_path, [])
            if any(replace(item, inventory_order=-1) == replace(spec, inventory_order=-1) for item in previous):
                raise ValueError(f"Duplicate projection: {spec.source_path}")
            previous.append(spec)
            if spec.source_path not in primitive_paths:
                raise ValueError(f"Missing primitive schema: {spec.source_path}")
            if spec.inventory_order in projection_orders or spec.inventory_order < 0:
                raise ValueError(f"Invalid inventory order: {spec.source_path}")
            paths[spec.source_path] = binding.binding_id
            projection_orders.add(spec.inventory_order)
            _validate_projection(spec, binding.domain)
        if set(declared_multi) != {path for path, items in local.items() if len(items) > 1}:
            raise ValueError(f"Undeclared or unused multi-projection path: {binding.binding_id}")
    if source_only_paths - primitive_paths.keys():
        raise ValueError("Source-only paths must have a primitive schema")
    if set(primitive_paths) != set(paths) | source_only_paths:
        raise ValueError("Primitive schemas must be explicitly typed or source-only")
