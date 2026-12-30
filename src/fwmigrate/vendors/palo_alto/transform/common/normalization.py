"""Deterministic value normalization helpers for PAN-OS transformations."""

from __future__ import annotations

import re

_PANOS_11_1_RE = re.compile(r"11\.1(?:\.\d+)?(?:-h\d+)?")


def is_standalone_panos_11_1(version: str | None, scopes) -> bool:
    """Return True only for standalone (non-Panorama) PAN-OS 11.1 configurations."""
    if not version or not _PANOS_11_1_RE.fullmatch(version):
        return False
    return not any(
        scope.kind in {"device-group", "template", "template-stack"}
        or scope.device_serial
        or scope.device_group
        for scope in scopes
    )


def normalize_bool_flag(value: str | None) -> bool | None:
    """Convert explicit PAN-OS yes/no strings to booleans without guessing."""
    if value is None:
        return None
    normalized = value.strip().lower()
    if normalized in {"yes", "true", "1"}:
        return True
    if normalized in {"no", "false", "0"}:
        return False
    return None


def normalize_port_tokens(value: str | None) -> tuple[str, ...]:
    """Split a PAN-OS port specification into trimmed tokens preserving order."""
    if not value:
        return ()
    return tuple(token for token in re.split(r"[\s,]+", value.strip()) if token)


def normalize_algorithm_list(values: list[str] | tuple[str, ...] | None) -> tuple[str, ...]:
    """Normalize algorithm/proposal lists preserving explicit order and deduplicating."""
    if not values:
        return ()
    return tuple(dict.fromkeys(item.strip() for item in values if item and item.strip()))


__all__ = [
    "is_standalone_panos_11_1",
    "normalize_algorithm_list",
    "normalize_bool_flag",
    "normalize_port_tokens",
]
