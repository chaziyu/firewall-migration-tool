"""Declarative FortiGate CLI field shapes."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType

from ..command_evaluator import FieldShape


@dataclass(frozen=True, slots=True)
class SectionSpec:
    """Primitive CLI shapes, independent of model and vendor semantics."""

    source_path: str
    fields: Mapping[str, FieldShape] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "fields", MappingProxyType(dict(self.fields)))


_SECTION_REGISTRY: dict[str, SectionSpec] = {}
SECTION_REGISTRY: Mapping[str, SectionSpec] = MappingProxyType(_SECTION_REGISTRY)


def _fields(*names: str) -> frozenset[str]:
    return frozenset(names)


def field_shapes(
    *, lists: Iterable[str] = (), integers: Iterable[str] = (),
    integer_lists: Iterable[str] = (), scalars: Iterable[str] = (),
) -> dict[str, FieldShape]:
    """Build a field mapping and reject conflicting declarations."""
    fields: dict[str, FieldShape] = {}
    for names, shape in ((lists, FieldShape.LIST), (integers, FieldShape.INTEGER),
                         (integer_lists, FieldShape.INTEGER_LIST), (scalars, FieldShape.SCALAR)):
        for name in names:
            if name in fields:
                raise ValueError(f"Duplicate field shape: {name}")
            fields[name] = shape
    return fields


def register_section(spec: SectionSpec) -> None:
    if spec.source_path in _SECTION_REGISTRY:
        raise ValueError(f"Section already registered: {spec.source_path!r}")
    _SECTION_REGISTRY[spec.source_path] = spec


def get_section_spec(source_path: str) -> SectionSpec | None:
    return SECTION_REGISTRY.get(source_path)


def registered_sections() -> tuple[str, ...]:
    return tuple(sorted(SECTION_REGISTRY))
