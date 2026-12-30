"""Common typed PAN-OS model construction helpers."""

from __future__ import annotations

from typing import Any
import xml.etree.ElementTree as ET

from ..context import PANWalkContext
from ..registry import PANSectionSpec
from .field_reader import capture_dict, entry_list_capture, read_generic_value
from .source_metadata import common_source_kwargs, source_fields
from .xml_reader import secret_leaf_exists


_FIELD_ALIASES = {
    "password_configured": ("phash", "password"),
    "group_object_attributes": ("group-object-attributes",),
    "group_member_attributes": ("group-member-attributes",),
    "group_name_attributes": ("group-name-attributes",),
    "user_object_attributes": ("user-object-attributes",),
    "user_name_attributes": ("user-name-attributes",),
    "user_email_attributes": ("user-email-attributes",),
    "group_email_attributes": ("group-email-attributes",),
    "container_object_attributes": ("container-object-attributes",),
    "ldap_serial_number_check": ("ldap-serial-number-check",),
    "alternate_username_1": ("alternate-username-1",),
    "alternate_username_2": ("alternate-username-2",),
    "alternate_username_3": ("alternate-username-3",),
    "last_modify_attribute": ("last-modify-attribute",),
}


def build_named_model(
    cls: type[Any],
    element: ET.Element,
    path: tuple[str, ...],
    context: PANWalkContext,
    source_order: int,
    spec: PANSectionSpec,
    *,
    secret_fields: tuple[str, ...] = (),
    secret_paths: dict[str, tuple[str, ...]] | None = None,
) -> Any:
    """Construct a typed PAN-OS model from spec metadata and element leaves."""
    extra, explicit = source_fields(element, spec)
    mapped_fields = {target: source for source, target in spec.field_map.items()}
    explicit.update(
        field
        for field, aliases in _FIELD_ALIASES.items()
        if any(element.find(tag) is not None for tag in aliases)
    )
    explicit = {
        name.replace("-", "_")
        for name in explicit
        if name.replace("-", "_") in cls.model_fields
    }
    fields: dict[str, Any] = {
        **common_source_kwargs(element, path, context, source_order),
        "raw_extra": extra,
        "explicit_fields": explicit,
    }
    reserved = {"raw_extra", "explicit_fields", "name", "source_path", "scope", "source_order"}
    for field_name in cls.model_fields:
        if field_name in fields or field_name in reserved:
            continue
        tags = tuple(
            tag
            for tag in dict.fromkeys(
                (
                    mapped_fields.get(field_name),
                    *_FIELD_ALIASES.get(field_name, ()),
                    {"pre_shared_key_configured": "pre-shared-key"}.get(field_name),
                    field_name.replace("_", "-"),
                )
            )
            if tag
        )
        if field_name in secret_fields:
            paths = (secret_paths or {}).get(field_name, tags)
            present = secret_leaf_exists(element, *paths)
            fields[field_name] = True if present else None
            if present:
                explicit.add(field_name)
        else:
            for tag in tags:
                extracted = read_generic_value(element, tag)
                if extracted is not None and not isinstance(extracted, dict):
                    fields[field_name] = extracted
                    break
    return cls(**fields)


def extract_named(cls: type[Any], *, secret_fields: tuple[str, ...] = ()):
    """Return an extractor callable for simple named PAN-OS sections."""

    def extract(
        element: ET.Element,
        path: tuple[str, ...],
        context: PANWalkContext,
        source_order: int,
        spec: PANSectionSpec,
    ) -> Any:
        return build_named_model(
            cls,
            element,
            path,
            context,
            source_order,
            spec,
            secret_fields=secret_fields,
        )

    return extract


def extract_structured(
    cls: type[Any],
    *,
    dict_fields: dict[str, str] | None = None,
    entry_list_fields: dict[str, str] | None = None,
    secret_fields: tuple[str, ...] = (),
    secret_paths: dict[str, tuple[str, ...]] | None = None,
    rulebase: bool = False,
    default_name: str | None = None,
    static_attrs: dict[str, Any] | None = None,
):
    """Return an extractor callable supporting nested dicts, entry lists, and secrets."""
    resolved_dict_fields = dict_fields or {}
    resolved_entry_list_fields = entry_list_fields or {}

    def extract(
        element: ET.Element,
        path: tuple[str, ...],
        context: PANWalkContext,
        source_order: int,
        spec: PANSectionSpec,
    ) -> Any:
        item = build_named_model(
            cls,
            element,
            path,
            context,
            source_order,
            spec,
            secret_fields=secret_fields,
            secret_paths=secret_paths,
        )
        if default_name is not None and not item.name:
            item.name = default_name
        if rulebase and "rulebase_position" in cls.model_fields:
            item.rulebase_position = context.rulebase_position
        if static_attrs:
            for attr, val in static_attrs.items():
                if attr in cls.model_fields:
                    setattr(item, attr, val)
        for tag, target in resolved_dict_fields.items():
            node = element.find(tag)
            if node is not None and target in cls.model_fields:
                setattr(item, target, capture_dict(node))
                item.explicit_fields.add(target)
        for tag, target in resolved_entry_list_fields.items():
            node = element.find(tag)
            if node is not None and target in cls.model_fields:
                setattr(item, target, entry_list_capture(node))
                item.explicit_fields.add(target)
        return item

    return extract
