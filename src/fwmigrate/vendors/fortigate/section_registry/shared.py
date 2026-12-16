"""Declarative FortiGate source field metadata."""

from __future__ import annotations

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Mapping


@dataclass(frozen=True, slots=True)
class SectionSpec:
    """
    Primitive source-field shape for one FortiGate config section.

    Field names use their original FortiGate CLI spelling.

    This registry describes only how explicit source values should be
    represented before FortiGate semantic extraction.

    It does not:
        - normalize field names
        - construct models
        - classify secrets
        - apply FortiOS defaults
        - resolve references
        - perform validation
        - know export/report destinations
    """

    source_path: str

    list_fields: frozenset[str] = field(
        default_factory=frozenset
    )

    integer_fields: frozenset[str] = field(
        default_factory=frozenset
    )

    integer_list_fields: frozenset[str] = field(
        default_factory=frozenset
    )

    scalar_fields: frozenset[str] = field(
        default_factory=frozenset
    )

    declared_fields: frozenset[str] = field(
        init=False,
        repr=False,
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "declared_fields",
            (
                self.list_fields
                | self.integer_fields
                | self.integer_list_fields
                | self.scalar_fields
            ),
        )


_SECTION_REGISTRY: dict[str, SectionSpec] = {}
SECTION_REGISTRY: Mapping[str, SectionSpec] = MappingProxyType(
    _SECTION_REGISTRY
)


def _fields(*names: str) -> frozenset[str]:
    return frozenset(names)


def register_section(spec: SectionSpec) -> None:
    """Register one immutable section specification."""

    if spec.source_path in _SECTION_REGISTRY:
        raise ValueError(
            f"Section already registered: {spec.source_path!r}"
        )

    categories = {
        "list_fields": spec.list_fields,
        "integer_fields": spec.integer_fields,
        "integer_list_fields": spec.integer_list_fields,
        "scalar_fields": spec.scalar_fields,
    }

    names = list(categories)

    for index, left_name in enumerate(names):
        for right_name in names[index + 1:]:
            overlap = (
                categories[left_name]
                & categories[right_name]
            )

            if overlap:
                raise ValueError(
                    f"{spec.source_path!r}: "
                    f"fields {sorted(overlap)!r} appear in both "
                    f"{left_name} and {right_name}"
                )

    _SECTION_REGISTRY[spec.source_path] = spec


def get_section_spec(
    source_path: str,
) -> SectionSpec | None:
    return SECTION_REGISTRY.get(source_path)


def registered_sections() -> tuple[str, ...]:
    return tuple(sorted(SECTION_REGISTRY))

