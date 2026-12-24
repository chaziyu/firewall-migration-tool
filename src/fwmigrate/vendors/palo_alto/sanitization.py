"""Redact PAN-OS credential leaves without removing IPsec configuration."""

import xml.etree.ElementTree as ET
from typing import Any

from fwmigrate.sanitization.secret_redaction import is_sensitive_key, sanitize_raw_text, sanitize_source_value


def _is_panos_sensitive_key(key: str) -> bool:
    return key.lower().replace("_", "-") == "authorization-code" or is_sensitive_key(key)


def is_panos_metadata(key: str, value: Any) -> bool:
    """PAN-OS 11.1 labels, public certificates and options are not credentials."""
    if not isinstance(value, str):
        return False
    key = key.lower().replace("_", "-")
    if key in {"password-label", "public-key"}:
        return True
    options = {
        "auto-retrieve-passcode": {"", "yes", "no"},
        "user-credential-or-client-cert-required": {"", "yes", "no"},
        "save-user-credentials": {"", "0", "1", "2", "3"},
        "domain-credentials": {""},
    }
    return key in options and value.strip() in options[key]


def sanitize_panos_value(key: str, value: Any) -> Any:
    if is_panos_metadata(key, value):
        return value
    if key.lower().replace("_", "-") == "authorization-code":
        return "[REDACTED]" if value is not None and value != "" else value
    if not _is_panos_sensitive_key(key):
        if isinstance(value, dict):
            return sanitize_panos_attributes(value)
        if isinstance(value, list):
            return [sanitize_panos_value(key, child) for child in value]
    return sanitize_source_value(key, value)


def sanitize_panos_attributes(value: Any) -> Any:
    """Keep the PAN-OS distinction when sanitized XML becomes nested evidence."""
    if not isinstance(value, dict):
        return value
    return {key: sanitize_panos_value(str(key), child) for key, child in value.items()}


_GP_PORTAL_GATEWAY_AUTH_TAGS = frozenset({
    "password-label",
    "auto-retrieve-passcode",
    "user-credential-or-client-cert-required",
})


def _is_metadata_node(element: ET.Element, ancestors: tuple[str, ...]) -> bool:
    if len(element) > 0:
        return False
    tag = element.tag
    n = len(ancestors)
    if tag in _GP_PORTAL_GATEWAY_AUTH_TAGS:
        if n >= 5 and ancestors[-5:] == ("global-protect-portal", "entry", "portal-config", "client-auth", "entry"):
            return is_panos_metadata(tag, element.text or "")
        if n >= 4 and ancestors[-4:] == ("global-protect-gateway", "entry", "client-auth", "entry"):
            return is_panos_metadata(tag, element.text or "")
        return False
    if tag == "save-user-credentials" and n >= 5 and ancestors[-5:] == (
        "global-protect-portal", "entry", "client-config", "configs", "entry",
    ):
        return is_panos_metadata(tag, element.text or "")
    if tag == "domain-credentials" and n >= 4 and ancestors[-4:] == (
        "url-filtering", "entry", "credential-enforcement", "mode",
    ):
        return is_panos_metadata(tag, element.text or "")
    if tag == "public-key" and n >= 2 and ancestors[-2:] == ("certificate", "entry"):
        return is_panos_metadata(tag, element.text or "")
    return False


def sanitize_panos_element(root: ET.Element, *, ancestors: tuple[str, ...] = ()) -> bool:
    """Redact sensitive PAN-OS XML leaves/attributes in one pass; return whether anything changed."""
    changed = False
    stack: list[tuple[ET.Element, tuple[str, ...]]] = [(root, ancestors)]
    while stack:
        element, ancestors = stack.pop()
        tag = element.tag
        is_container = (
            tag in {"auto-key", "manual-key"}
            and len(ancestors) >= 2
            and ancestors[-1] == "entry"
            and ancestors[-2] == "ipsec"
            and not (element.text or "").strip()
        )
        is_meta = _is_metadata_node(element, ancestors)
        redacted = False
        if tag.lower().replace("_", "-") == "authorization-code" and not len(element) and not element.attrib and not (element.text or "").strip():
            continue
        if _is_panos_sensitive_key(tag) and not is_container and not is_meta:
            if len(element) or element.attrib or element.text != "[REDACTED]":
                changed = True
            element.clear()
            element.text = "[REDACTED]"
            redacted = True
        else:
            if element.attrib:
                for key, val in tuple(element.attrib.items()):
                    if _is_panos_sensitive_key(key) and val != "[REDACTED]":
                        element.set(key, "[REDACTED]")
                        changed = True
            if element.text and not is_meta and not element.text.isspace():
                new_text = sanitize_raw_text(element.text)
                if new_text != element.text:
                    element.text = new_text
                    changed = True
        if element.tail and not element.tail.isspace():
            new_tail = sanitize_raw_text(element.tail)
            if new_tail != element.tail:
                element.tail = new_tail
                changed = True
        if not redacted and len(element):
            child_ancestors = (*ancestors, tag)
            for child in reversed(element):
                stack.append((child, child_ancestors))
    return changed
