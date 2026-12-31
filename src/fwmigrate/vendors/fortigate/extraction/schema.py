"""Section ownership, CLI shapes and source projection metadata."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType, UnionType
from typing import Any, Union, get_args, get_origin

from pydantic import BaseModel

from ..command_evaluator import FieldShape

INTERNAL_FIELDS = frozenset(
    {
        "raw_extra",
        "explicit_fields",
        "unset_fields",
        "source_scope",
        "source_key",
        "source_parents",
        "address_family",
        "vdom",
        "cli_scope",
        "cli_vdom",
    }
)


def infer_shape(annotation: Any) -> FieldShape | None:
    """Infer only unambiguous CLI primitive types."""
    if get_origin(annotation) in (Union, UnionType):
        types = [item for item in get_args(annotation) if item is not type(None)]
        return infer_shape(types[0]) if len(types) == 1 else None
    return {
        str: FieldShape.SCALAR,
        int: FieldShape.INTEGER,
        list[str]: FieldShape.LIST,
        list[int]: FieldShape.INTEGER_LIST,
    }.get(annotation)


def field_shapes(
    *, lists=(), integers=(), integer_lists=(), scalars=()
) -> dict[str, FieldShape]:
    result = {}
    for names, shape in (
        (lists, FieldShape.LIST),
        (integers, FieldShape.INTEGER),
        (integer_lists, FieldShape.INTEGER_LIST),
        (scalars, FieldShape.SCALAR),
    ):
        for name in names:
            if name in result:
                raise ValueError(f"Duplicate field shape: {name}")
            result[name] = shape
    return result


@dataclass(frozen=True, slots=True)
class SectionSpec:
    path: str
    destination: tuple[str, str]
    identity: str | None = "name"
    model: type[BaseModel] | None = None
    mode: str = "edit"
    merge_repeated: bool = False
    destination_policy: str = "list"
    skip_empty: bool = False
    field_map: Mapping[str, str] = field(default_factory=dict)
    cli_fields: Iterable[str] = ()
    cli_overrides: Mapping[str, FieldShape] = field(default_factory=dict)
    secret_flags: Mapping[str, str] = field(default_factory=dict)
    review_keys: tuple[str, ...] = ()
    fixed_fields: Mapping[str, Any] = field(default_factory=dict)
    handler: Callable[..., None] | None = None
    owner: str | None = None
    order: tuple[int, int] = (0, 0)
    invocations: tuple[tuple[str, ...], ...] = ((),)
    nested_fields: tuple[str, ...] = ()
    parent_fields: tuple[str | None, ...] = ()
    filter_field: str | None = None
    filter_value: Any = None
    child_filter_field: str | None = None
    child_filter_value: Any = None
    inventory_order: int = -1
    fields: Mapping[str, FieldShape] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        shapes = {}
        if self.cli_fields:
            if self.model is None:
                raise ValueError(f"Model required for inferred fields: {self.path}")
            for cli_name in self.cli_fields:
                target = self.field_map.get(cli_name, cli_name.replace("-", "_"))
                if target in INTERNAL_FIELDS or target == self.identity:
                    continue
                info = self.model.model_fields.get(target)
                shape = infer_shape(info.annotation) if info else None
                if shape is None:
                    raise ValueError(
                        f"Missing CLI override for {self.path}: {cli_name}"
                    )
                shapes[cli_name] = shape
        shapes.update(self.cli_overrides)
        object.__setattr__(self, "fields", MappingProxyType(shapes))
        for name in ("field_map", "cli_overrides", "secret_flags", "fixed_fields"):
            object.__setattr__(self, name, MappingProxyType(dict(getattr(self, name))))


_SECTIONS: dict[str, SectionSpec] = {}
SECTION_REGISTRY: Mapping[str, SectionSpec] = MappingProxyType(_SECTIONS)


def register_section(spec: SectionSpec) -> None:
    if spec.path in _SECTIONS:
        raise ValueError(f"Duplicate section: {spec.path}")
    _SECTIONS[spec.path] = spec
