"""Validated offline reader for Cisco FMC collection snapshots and bundles."""

from __future__ import annotations

from dataclasses import dataclass
import json
from typing import Any

from fwmigrate.collection.contracts import CollectedSource
from fwmigrate.collection.snapshot import (
    FORMAT as SNAPSHOT_FORMAT,
    MAX_BYTES,
    validate_snapshot_envelope,
    validate_snapshot_size,
)

from .detector import FMC_BUNDLE_FORMAT, is_fmc_bundle_payload, is_fmc_snapshot_payload


@dataclass(frozen=True)
class FMCSnapshotReadResult:
    """Normalized FMC bundle JSON and preserved snapshot metadata."""

    bundle_json: str
    payload: dict[str, Any]
    collected: CollectedSource | None = None


def _validate_fmc_bundle_structure(payload: dict[str, Any]) -> None:
    if not is_fmc_bundle_payload(payload):
        raise ValueError("Unsupported or malformed Cisco FMC bundle.")
    for key in ("devices", "access_policies", "nat_policies", "fmc_users", "fmc_roles"):
        if key in payload and not isinstance(payload[key], list):
            raise ValueError(f"Cisco FMC bundle field '{key}' must be a list.")
    for key in ("domain", "objects", "scope", "collection", "collection_evidence", "coverage"):
        if key in payload and payload[key] is not None and not isinstance(payload[key], dict):
            raise ValueError(f"Cisco FMC bundle field '{key}' must be an object.")
    if "resource_manifest" in payload and payload["resource_manifest"] is not None and not isinstance(payload["resource_manifest"], list):
        raise ValueError("Cisco FMC bundle field 'resource_manifest' must be a list.")
    objects = payload.get("objects")
    if isinstance(objects, dict):
        for family, value in objects.items():
            if not isinstance(value, (list, dict)):
                raise ValueError(f"Cisco FMC objects collection '{family}' must be a list or object.")


def _merge_snapshot_metadata(bundle: dict[str, Any], collected: CollectedSource) -> dict[str, Any]:
    merged = dict(bundle)
    meta = collected.metadata if isinstance(collected.metadata, dict) else {}
    if meta.get("fmc_version") and not merged.get("fmc_version"):
        merged["fmc_version"] = meta["fmc_version"]
    if meta.get("scope") and not merged.get("scope"):
        merged["scope"] = meta["scope"]
    if meta.get("domain") and not isinstance(merged.get("domain"), dict):
        merged["domain"] = {"name": meta["domain"]}
    if "collection" not in merged or not isinstance(merged["collection"], dict):
        merged["collection"] = {
            "management_mode": meta.get("management_mode", "fmc"),
            "status": collected.status.value,
            "collection_status": meta.get("collection_status", collected.status.value),
            "parts": [
                {
                    "name": part.name,
                    "status": part.status,
                    "complete": part.complete,
                    "count": part.count,
                    "failure_reason": part.failure_reason,
                }
                for part in collected.parts
            ],
            **({"scope": meta["scope"]} if meta.get("scope") else {}),
            **({"configuration_state": meta["configuration_state"]} if meta.get("configuration_state") else {}),
            **({"pending_changes": meta["pending_changes"]} if meta.get("pending_changes") else {}),
            **({"fmc_version": meta["fmc_version"]} if meta.get("fmc_version") else {}),
        }
    return merged


def read_fmc_snapshot(
    raw_or_text: bytes | str,
    *,
    include_bundle_json: bool = True,
    payload: dict[str, Any] | None = None,
) -> FMCSnapshotReadResult:
    """Read and validate an FMC collection snapshot or standalone FMC JSON bundle."""
    stripped = ""
    if payload is not None:
        if not isinstance(payload, dict):
            raise ValueError("Cisco FMC snapshot must be a JSON object.")
        validate_snapshot_size(payload, max_bytes=MAX_BYTES)
        top = payload
    else:
        if isinstance(raw_or_text, bytes):
            validate_snapshot_size(raw_or_text, max_bytes=MAX_BYTES)
            try:
                text = raw_or_text.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ValueError("Cisco FMC snapshot must be valid UTF-8 JSON.") from exc
        elif isinstance(raw_or_text, str):
            validate_snapshot_size(raw_or_text, max_bytes=MAX_BYTES)
            text = raw_or_text
        else:
            raise ValueError("Cisco FMC snapshot must be bytes or text.")

        stripped = text.lstrip("\ufeff \t\r\n")
        if not stripped.startswith("{"):
            raise ValueError("Cisco FMC snapshot must be a JSON object.")

        try:
            top = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValueError("Malformed Cisco FMC JSON.") from exc

        if not isinstance(top, dict):
            raise ValueError("Cisco FMC snapshot must be a JSON object.")

    if top.get("format") == SNAPSHOT_FORMAT:
        if not is_fmc_snapshot_payload(top):
            raise ValueError("Snapshot vendor_id is not 'cisco_ftd'.")
        collected = validate_snapshot_envelope(top)
        try:
            inner = json.loads(collected.source_text)
        except json.JSONDecodeError as exc:
            raise ValueError("FMC snapshot source_text is not valid JSON.") from exc
        if not isinstance(inner, dict):
            raise ValueError("FMC snapshot source_text must be a JSON object.")
        if inner.get("format") not in {None, FMC_BUNDLE_FORMAT} and not is_fmc_bundle_payload(inner):
            raise ValueError(f"Unsupported FMC inner format: {inner.get('format')!r}")
        from ..collection_source import CiscoFTDCollectedSourceSanitizer

        sanitized_inner = CiscoFTDCollectedSourceSanitizer().sanitize_data(inner)
        _validate_fmc_bundle_structure(sanitized_inner)
        merged = _merge_snapshot_metadata(sanitized_inner, collected)
        return FMCSnapshotReadResult(
            bundle_json=json.dumps(merged) if include_bundle_json else "",
            payload=merged,
            collected=collected,
        )

    _validate_fmc_bundle_structure(top)
    bundle_json = (stripped or json.dumps(top)) if include_bundle_json else ""
    return FMCSnapshotReadResult(bundle_json=bundle_json, payload=top, collected=None)
