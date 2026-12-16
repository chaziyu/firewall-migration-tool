"""PAN-OS extended section extractors (shared)."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Any


from ...sanitization import sanitize_panos_attributes
from ...schema_registry import PANPathSpec
from ...source_context import PANWalkContext
from ..common import secret_leaf_exists, source_fields, structured_xml_capture


_FIELD_ALIASES = {
    "password_configured": ("phash", "password"),
    "group_object_attributes": ("group-object-attributes",), "group_member_attributes": ("group-member-attributes",),
    "group_name_attributes": ("group-name-attributes",), "user_object_attributes": ("user-object-attributes",),
    "user_name_attributes": ("user-name-attributes",), "user_email_attributes": ("user-email-attributes",),
    "group_email_attributes": ("group-email-attributes",), "container_object_attributes": ("container-object-attributes",),
    "ldap_serial_number_check": ("ldap-serial-number-check",), "alternate_username_1": ("alternate-username-1",),
    "alternate_username_2": ("alternate-username-2",), "alternate_username_3": ("alternate-username-3",),
    "last_modify_attribute": ("last-modify-attribute",),
}


def _text(node: ET.Element) -> str | None:
    return (node.text or "").strip() or None

def _value(node: ET.Element, tag: str) -> Any:
    child = node.find(tag)
    if child is None:
        return None
    members = child.findall("member")
    if members:
        return [_text(item) or item.get("name") or "" for item in members]
    if len(child) == 0:
        return _text(child)
    return {item.tag: (_text(item) if len(item) == 0 else _value(child, item.tag)) for item in child}

def _named(cls, element: ET.Element, path: tuple[str, ...], context: PANWalkContext, source_order: int, spec: PANPathSpec, *, secret_fields=(), secret_paths=None):
    extra, explicit = source_fields(element, spec)
    mapped_fields = {target: source for source, target in spec.field_map.items()}
    explicit.update(field for field, aliases in _FIELD_ALIASES.items() if any(element.find(tag) is not None for tag in aliases))
    explicit = {name.replace("-", "_") for name in explicit if name.replace("-", "_") in cls.model_fields}
    fields = {"name": element.get("name"), "source_path": "/".join(path), "scope": context.scope, "source_order": source_order,
              "raw_extra": extra, "explicit_fields": explicit}
    for field in cls.model_fields:
        if field in fields or field in {"raw_extra", "explicit_fields", "name", "source_path", "scope", "source_order"}:
            continue
        tags = tuple(tag for tag in dict.fromkeys((mapped_fields.get(field), *_FIELD_ALIASES.get(field, ()), {"pre_shared_key_configured": "pre-shared-key"}.get(field), field.replace("_", "-"))) if tag)
        if field in secret_fields:
            paths = (secret_paths or {}).get(field, tags)
            present = secret_leaf_exists(element, *paths)
            fields[field] = True if present else None
            if present:
                explicit.add(field)
        else:
            for tag in tags:
                if not tag:
                    continue
                value = _value(element, tag)
                if value is not None and not isinstance(value, dict):
                    fields[field] = value
                    break
    return cls(**fields)

def extract_named(cls, *, secret_fields=()):
    def extract(element: ET.Element, path: tuple[str, ...], context: PANWalkContext, source_order: int, spec: PANPathSpec):
        return _named(cls, element, path, context, source_order, spec, secret_fields=secret_fields)
    return extract

def _entry_list_capture(container: ET.Element) -> list[dict[str, Any]]:
    rows = []
    for entry in container.findall("entry"):
        captured = structured_xml_capture(entry)
        row = {"name": entry.get("name")}
        if isinstance(captured, dict):
            row.update(captured)
        elif captured:
            row["value"] = captured
        rows.append(sanitize_panos_attributes(row))
    return rows

def extract_structured(
    cls,
    *,
    dict_fields: dict[str, str] | None = None,
    entry_list_fields: dict[str, str] | None = None,
    secret_fields: tuple[str, ...] = (),
    secret_paths: dict[str, tuple[str, ...]] | None = None,
    rulebase: bool = False,
    default_name: str | None = None,
    static_attrs: dict[str, Any] | None = None,
):
    dict_fields = dict_fields or {}
    entry_list_fields = entry_list_fields or {}

    def extract(element: ET.Element, path: tuple[str, ...], context: PANWalkContext, source_order: int, spec: PANPathSpec):
        item = _named(
            cls, element, path, context, source_order, spec,
            secret_fields=secret_fields, secret_paths=secret_paths,
        )
        if default_name is not None and not item.name:
            item.name = default_name
        if rulebase and "rulebase_position" in cls.model_fields:
            item.rulebase_position = context.rulebase_position
        if static_attrs:
            for attr, val in static_attrs.items():
                if attr in cls.model_fields:
                    setattr(item, attr, val)
        for tag, target in dict_fields.items():
            node = element.find(tag)
            if node is not None and target in cls.model_fields:
                captured = structured_xml_capture(node)
                setattr(item, target, sanitize_panos_attributes(captured) if isinstance(captured, dict) else {"value": sanitize_panos_attributes(captured)})
                item.explicit_fields.add(target)
        for tag, target in entry_list_fields.items():
            node = element.find(tag)
            if node is not None and target in cls.model_fields:
                setattr(item, target, _entry_list_capture(node))
                item.explicit_fields.add(target)
        return item
    return extract
