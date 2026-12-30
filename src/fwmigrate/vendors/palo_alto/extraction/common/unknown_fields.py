"""Centralised lossless, sanitised unknown XML field capture."""

from __future__ import annotations

from typing import Any
import xml.etree.ElementTree as ET

from fwmigrate.sanitization.secret_redaction import sanitize_source_attributes

from ...sanitization import sanitize_panos_attributes


def structured_xml_capture(element: ET.Element) -> object:
    """Capture an XML element recursively into plain JSON-safe structures."""
    children: dict[str, object] = {}
    for child in element:
        captured = structured_xml_capture(child)
        if child.tag in children:
            current = children[child.tag]
            children[child.tag] = [
                *(current if isinstance(current, list) else [current]),
                captured,
            ]
        else:
            children[child.tag] = captured
    text = (element.text or "").strip()
    if children:
        if text:
            children["#text"] = text
        if element.attrib:
            children["@attributes"] = dict(element.attrib)
        return children
    if element.attrib:
        result: dict[str, object] = {"@attributes": dict(element.attrib)}
        if text:
            result["#text"] = text
        return result
    return text


def capture_unknown_children(element: ET.Element, handled: set[str]) -> dict[str, Any]:
    """Capture unknown child elements with PAN-OS attribute sanitization."""
    result = {
        child.tag: structured_xml_capture(child)
        for child in element
        if child.tag not in handled
    }
    return sanitize_panos_attributes(result)


def capture_unknown_attributes(
    element: ET.Element,
    handled: set[str] = {"name"},
) -> dict[str, Any]:
    """Capture unknown XML attributes with source attribute sanitization."""
    return sanitize_source_attributes(
        {key: val for key, val in element.attrib.items() if key not in handled}
    )


def raw_extra(element: ET.Element, known: set[str]) -> dict[str, Any]:
    """Capture unknown children and attributes for a PAN-OS XML element."""
    result = capture_unknown_children(element, known)
    attributes = capture_unknown_attributes(element)
    if attributes:
        result["@attributes"] = attributes
    return sanitize_panos_attributes(result)


def take_leaf(element: ET.Element | None, extra: dict[str, Any], path: str) -> tuple[bool, str | None]:
    """Move a single plain XML leaf out of ``extra`` and return its text value."""
    nodes = element.findall(path) if element is not None else []
    if len(nodes) != 1 or nodes[0].attrib or len(nodes[0]):
        return False, None
    parts = path.split("/")
    current = extra
    parents: list[tuple[dict[str, Any], str]] = []
    for part in parts[:-1]:
        if not isinstance(current.get(part), dict):
            return False, None
        parents.append((current, part))
        current = current[part]
    if parts[-1] not in current:
        return False, None
    current.pop(parts[-1])
    for parent, key in reversed(parents):
        if not parent[key]:
            parent.pop(key)
    node = nodes[0]
    return True, (node.text or "").strip()
