"""Shared source metadata and explicit/unknown field tracking."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any
import xml.etree.ElementTree as ET

from ..context import PANWalkContext
from .unknown_fields import raw_extra

if TYPE_CHECKING:
    from ..registry import PANSectionSpec


def common_source_kwargs(
    element: ET.Element,
    path: tuple[str, ...],
    context: PANWalkContext,
    source_order: int,
    *,
    include_name: bool = True,
    include_rulebase: bool = False,
) -> dict[str, Any]:
    """Build standard source identity kwargs shared by typed PAN-OS models."""
    kwargs: dict[str, Any] = {
        "source_path": "/".join(path),
        "scope": context.scope,
        "source_order": source_order,
    }
    if include_name:
        kwargs["name"] = element.get("name")
    if include_rulebase:
        kwargs["rulebase_position"] = context.rulebase_position
    return kwargs


def typed_fields(
    element: ET.Element,
    known: set[str],
    field_map: dict[str, str] | None = None,
    nested_fields: dict[str, str] | None = None,
) -> tuple[dict[str, Any], set[str]]:
    """Capture unknown XML and explicit model field names for a nested element."""
    explicit = {
        (field_map or {}).get(child.tag, child.tag)
        for child in element
        if child.tag in known
    }
    explicit.update(
        target
        for source, target in (nested_fields or {}).items()
        if element.find(source) is not None
    )
    return raw_extra(element, known), explicit


def source_fields(
    element: ET.Element,
    spec: PANSectionSpec,
    handled_nested: dict[str, str] | None = None,
) -> tuple[dict[str, Any], set[str]]:
    """Capture unknown XML and explicit model field names from a section spec."""
    known = (
        spec.scalar_fields
        | spec.member_list_fields
        | spec.entry_list_fields
        | spec.nested_fields
    )
    explicit = {
        spec.field_map.get(child.tag, child.tag)
        for child in element
        if child.tag in known
    }
    explicit.update(
        target
        for source, target in (handled_nested or {}).items()
        if element.find(source) is not None
    )
    extra = raw_extra(element, set(known))
    for source in spec.member_list_fields:
        container = element.find(source)
        if container is None:
            continue
        nested_extra = raw_extra(container, {"member"})
        if nested_extra:
            extra.setdefault("nested", {})[source] = nested_extra
    return extra, explicit
