"""Low-level PAN-OS XML node reading helpers."""

from __future__ import annotations

import xml.etree.ElementTree as ET


def text_or_none(element: ET.Element | None) -> str | None:
    """Return stripped text content, preserving empty string when element exists."""
    if element is None:
        return None
    return (element.text or "").strip()


def non_empty_text(element: ET.Element | None) -> str | None:
    """Return stripped text content, or None when absent or whitespace-only."""
    if element is None:
        return None
    return (element.text or "").strip() or None


def scalar_or_member(element: ET.Element | None, tag: str) -> str | None:
    """Read a leaf text value or first non-empty child text under ``tag``."""
    node = element.find(tag) if element is not None else None
    if node is None:
        return None
    return (node.text or next((child.text for child in node if child.text), "")).strip() or None


def secret_leaf_exists(element: ET.Element | None, *paths: str) -> bool | None:
    """Return presence metadata without ever reading a secret value."""
    if element is None:
        return None
    for path in paths:
        if element.find(path) is not None:
            return True
    return False


def first_branch(element: ET.Element | None) -> ET.Element | None:
    """Return the first child element if present."""
    return next(iter(element), None) if element is not None else None


def find_entries(element: ET.Element | None, *tags: str) -> list[ET.Element] | None:
    """Return ``<entry>`` elements under the first matching child tag."""
    if element is None:
        return None
    for tag in tags:
        section = element.find(tag)
        if section is not None:
            return section.findall("entry")
    return None
