"""Presentation-only LDAP group names; never a directory identity resolver."""

import re

_HEX = frozenset("0123456789abcdefABCDEF")
_ESCAPABLE = frozenset(' "#+,;<=>\\')
_DOMAIN_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")


def _rdns(value: str) -> list[str]:
    """Split on unescaped commas. Complex/multi-valued RDNs stay opaque."""
    parts = []
    start = 0
    escaped = False
    for index, char in enumerate(value):
        if escaped:
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == "+":
            raise ValueError("Multi-valued RDN")
        elif char == ",":
            parts.append(value[start:index])
            start = index + 1
    if escaped:
        raise ValueError("Trailing escape")
    return [*parts, value[start:]]


def _decode_value(value: str) -> str:
    if not value or value.startswith((" ", "#")):
        raise ValueError("Unsupported RDN value")
    out = bytearray()
    index = 0
    while index < len(value):
        char = value[index]
        if char == "\\":
            index += 1
            if index == len(value):
                raise ValueError("Trailing escape")
            if index + 1 < len(value) and value[index] in _HEX and value[index + 1] in _HEX:
                out.append(int(value[index:index + 2], 16))
                index += 2
                continue
            if value[index] not in _ESCAPABLE:
                raise ValueError("Unsupported escape")
            char = value[index]
        elif char in '",+;<>=' or (char == " " and index == len(value) - 1):
            raise ValueError("Unescaped special character")
        out.extend(char.encode("utf-8"))
        index += 1
    result = out.decode("utf-8")
    if not result or any(ord(char) < 32 or ord(char) == 127 for char in result):
        raise ValueError("Unsupported control character")
    return result


def directory_group_fields(identifier: str) -> dict[str, str | None]:
    """Derive labels from simple CN/OU/DC DNs, retaining ambiguous names verbatim.

    The original identifier is owned by the caller; this helper never changes
    it, resolves references, infers account state, or queries a directory.
    """
    fallback = {"directory_group_name": identifier, "directory_location": None, "directory_domain": None}
    try:
        attributes = []
        for part in _rdns(identifier):
            key, sep, value = part.lstrip(" ").partition("=")
            key = key.upper()
            if not sep or key not in {"CN", "OU", "DC"}:
                return fallback
            attributes.append((key, _decode_value(value)))
        if not attributes or attributes[0][0] != "CN":
            return fallback
        parents = []
        domain = []
        for key, value in attributes[1:]:
            if key == "DC":
                if not _DOMAIN_LABEL.fullmatch(value):
                    return fallback
                domain.append(value.lower())
            elif domain:
                return fallback
            else:
                parents.append(value)
        return {
            "directory_group_name": attributes[0][1],
            "directory_location": " / ".join(parents) or None,
            "directory_domain": ".".join(domain) or None,
        }
    except (ValueError, UnicodeError):
        return fallback
