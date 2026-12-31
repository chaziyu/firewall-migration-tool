"""The unified FortiGate section catalogue and ownership checks."""

from __future__ import annotations

from inspect import signature
from typing import get_args, get_origin

from pydantic import BaseModel

from ..model.config import FortiGateConfig
from .schema import SECTION_REGISTRY, SectionSpec
from .sections import (  # noqa: F401
    automation,
    certificates,
    firewall,
    identity,
    logging,
    nat,
    network,
    objects,
    routing,
    security,
    switching,
    system,
    vpn,
    wireless,
)


def _models(annotation) -> set[type[BaseModel]]:
    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        return {annotation}
    return set().union(*(_models(arg) for arg in get_args(annotation)))


def _mapping(annotation) -> bool:
    return get_origin(annotation) is dict or any(
        _mapping(arg) for arg in get_args(annotation)
    )


def _validate_destination(spec: SectionSpec) -> None:
    domain, collection = spec.destination
    if domain not in FortiGateConfig.model_fields:
        raise ValueError(f"Invalid destination domain: {spec.path}")
    models = _models(FortiGateConfig.model_fields[domain].annotation)
    if not any(collection in model.model_fields for model in models):
        raise ValueError(f"Invalid collection: {spec.path}")
    models = set().union(
        *(
            _models(model.model_fields[collection].annotation)
            for model in models
            if collection in model.model_fields
        )
    )
    if spec.model and spec.model not in models:
        raise ValueError(f"Invalid model for {spec.path}")
    if spec.filter_field and not any(
        spec.filter_field in model.model_fields for model in models
    ):
        raise ValueError(f"Invalid root filter: {spec.path}")
    if spec.filter_field == "address_family" and spec.filter_value not in {
        "ipv4",
        "ipv6",
    }:
        raise ValueError(f"Invalid address family: {spec.path}")
    if len(spec.parent_fields) > len(spec.nested_fields):
        raise ValueError(f"Invalid parent selectors: {spec.path}")
    mapping_leaf = False
    for position, field in enumerate(spec.nested_fields):
        parent = (
            spec.parent_fields[position] if position < len(spec.parent_fields) else None
        )
        if parent and not any(parent in model.model_fields for model in models):
            raise ValueError(f"Invalid parent selector: {spec.path}")
        fields = [
            model.model_fields[field] for model in models if field in model.model_fields
        ]
        if not fields:
            raise ValueError(f"Invalid nested destination: {spec.path}")
        mapping_leaf = any(_mapping(info.annotation) for info in fields)
        models = set().union(*(_models(info.annotation) for info in fields))
    for selector in (spec.identity, spec.child_filter_field):
        if (
            selector
            and not mapping_leaf
            and not any(selector in model.model_fields for model in models)
        ):
            raise ValueError(f"Invalid selector {selector}: {spec.path}")


def validate_sections(sections) -> None:
    orders = set()
    inventory = set()
    for spec in sections.values():
        _validate_destination(spec)
        if spec.inventory_order < 0 or spec.inventory_order in inventory:
            raise ValueError(f"Invalid inventory order: {spec.path}")
        inventory.add(spec.inventory_order)
        if spec.owner:
            owner = sections.get(spec.owner)
            if owner is None or owner.owner or owner.handler is None:
                raise ValueError(f"Invalid extraction owner: {spec.path}")
        else:
            if spec.order in orders:
                raise ValueError(f"Duplicate extraction order: {spec.path}")
            orders.add(spec.order)
            if spec.handler:
                for args in spec.invocations:
                    signature(spec.handler).bind(None, None, *args)
            elif (
                spec.model is None
                or spec.nested_fields
                or spec.mode not in {"edit", "config"}
            ):
                raise ValueError(f"Missing extraction handler: {spec.path}")
            elif (
                spec.mode == "edit" and spec.identity is None
            ) or spec.destination_policy not in {"list", "tuple"}:
                raise ValueError(f"Invalid extraction mode: {spec.path}")


validate_sections(SECTION_REGISTRY)
SECTIONS = tuple(
    sorted((s for s in SECTION_REGISTRY.values() if not s.owner), key=lambda s: s.order)
)
TYPED_SECTIONS = tuple(
    sorted(SECTION_REGISTRY.values(), key=lambda s: s.inventory_order)
)


def get_section_spec(path: str) -> SectionSpec | None:
    return SECTION_REGISTRY.get(path)


def registered_sections() -> tuple[str, ...]:
    return tuple(sorted(SECTION_REGISTRY))
