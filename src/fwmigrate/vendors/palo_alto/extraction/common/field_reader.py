"""Shared PAN-OS XML field readers for scalars, lists, entries, and dicts."""

from __future__ import annotations

from typing import Any
import xml.etree.ElementTree as ET

from ...sanitization import sanitize_panos_attributes
from .unknown_fields import structured_xml_capture
from .xml_reader import non_empty_text, text_or_none


def value(element: ET.Element | None, tag: str) -> str | None:
    """Read a scalar tag preserving empty string when the tag is present."""
    return text_or_none(element.find(tag)) if element is not None else None


def optional_value(element: ET.Element | None, tag: str) -> str | None:
    """Read a scalar tag returning None when absent or whitespace-only."""
    return non_empty_text(element.find(tag)) if element is not None else None


def values(element: ET.Element | None, tag: str) -> list[str] | None:
    """Read a ``<member>`` list under ``tag``, returning None if container is absent."""
    child = element.find(tag) if element is not None else None
    if child is None:
        return None
    return [
        (item.text or item.get("name") or "").strip()
        for item in child
        if item.tag == "member"
    ]


def flexible_values(element: ET.Element | None, tag: str) -> list[str] | None:
    """Read ``<member>`` items or fall back to single text value under ``tag``."""
    child = element.find(tag) if element is not None else None
    if child is None:
        return None
    members = child.findall("member")
    if members:
        return [non_empty_text(item) or item.get("name") or "" for item in members]
    text = non_empty_text(child)
    return [text] if text is not None else []


def entry_or_member_values(element: ET.Element | None, tag: str) -> list[str] | None:
    """Read ``<member>`` items, ``<entry name=...>`` names, or single text under ``tag``."""
    child = element.find(tag) if element is not None else None
    if child is None:
        return None
    members = child.findall("member")
    if members:
        return [non_empty_text(item) or item.get("name") or "" for item in members]
    entries = child.findall("entry")
    if entries:
        return [entry.get("name") or non_empty_text(entry) or "" for entry in entries]
    text = non_empty_text(child)
    return [text] if text is not None else []


def read_generic_value(node: ET.Element, tag: str) -> Any:
    """Read a scalar, member list, or nested dict value for generic extraction."""
    child = node.find(tag)
    if child is None:
        return None
    members = child.findall("member")
    if members:
        return [non_empty_text(item) or item.get("name") or "" for item in members]
    if len(child) == 0:
        return non_empty_text(child)
    return {
        item.tag: (non_empty_text(item) if len(item) == 0 else read_generic_value(child, item.tag))
        for item in child
    }


def capture_dict(element: ET.Element | None) -> dict[str, Any] | None:
    """Capture a nested XML element as a sanitized dictionary."""
    if element is None:
        return None
    captured = structured_xml_capture(element)
    return sanitize_panos_attributes(captured) if isinstance(captured, dict) else {"value": sanitize_panos_attributes(captured)}


def entry_list_capture(container: ET.Element) -> list[dict[str, Any]]:
    """Capture a list of ``<entry>`` children as sanitized dictionaries."""
    rows: list[dict[str, Any]] = []
    for entry in container.findall("entry"):
        captured = structured_xml_capture(entry)
        row: dict[str, Any] = {"name": entry.get("name")}
        if isinstance(captured, dict):
            row.update(captured)
        elif captured:
            row["value"] = captured
        rows.append(sanitize_panos_attributes(row))
    return rows
