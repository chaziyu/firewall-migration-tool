"""Content-based format detection for Cisco FMC snapshots and bundles."""

from __future__ import annotations

import json
from typing import Any

from fwmigrate.collection.snapshot import FORMAT as SNAPSHOT_FORMAT

FMC_BUNDLE_FORMAT = "cisco-fmc-rest-export-v1"
_FMC_LEGACY_SOURCES = {"fmc-rest-api", "cisco-fmc-rest-api"}
_FMC_BUNDLE_KEYS = ("access_policies", "nat_policies", "objects", "devices")


def is_fmc_bundle_payload(payload: Any) -> bool:
    """Return True when a decoded JSON object is an FMC REST export or legacy FMC bundle."""
    if not isinstance(payload, dict):
        return False
    if payload.get("format") == FMC_BUNDLE_FORMAT:
        return True
    return (
        payload.get("source") in _FMC_LEGACY_SOURCES
        and any(key in payload for key in _FMC_BUNDLE_KEYS)
    )


def is_fmc_snapshot_payload(payload: Any) -> bool:
    """Return True when a decoded JSON object is an fwmigrate FMC collection snapshot."""
    return (
        isinstance(payload, dict)
        and payload.get("format") == SNAPSHOT_FORMAT
        and payload.get("vendor_id") == "cisco_ftd"
    )


def detect_fmc_payload_format(payload: Any) -> str | None:
    """Identify Cisco FMC snapshot or bundle format from an already-decoded JSON object."""
    if not isinstance(payload, dict):
        return None
    if is_fmc_snapshot_payload(payload):
        return SNAPSHOT_FORMAT
    if payload.get("format") == FMC_BUNDLE_FORMAT:
        return FMC_BUNDLE_FORMAT
    if is_fmc_bundle_payload(payload):
        return "fmc-rest-legacy"
    return None


def detect_fmc_source_format(content: str) -> str | None:
    """Identify Cisco FMC snapshot or bundle format from content rather than file extension."""
    if not isinstance(content, str):
        return None
    stripped = content.lstrip("\ufeff \t\r\n")
    if not stripped.startswith("{"):
        return None
    try:
        payload = json.loads(stripped)
    except (TypeError, ValueError):
        return None
    return detect_fmc_payload_format(payload)
