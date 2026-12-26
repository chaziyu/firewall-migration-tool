"""Single HMAC-SHA256 artifact signing, verification, and export writer.

Process-local ephemeral keys are used intentionally for desktop restarts and
single-tab browser session expiry. Restarting the process or running multiple
worker processes invalidates any in-memory client-held artifacts signed by
another process (fail-closed by design).
"""

from __future__ import annotations

import dataclasses
from enum import Enum
import hashlib
import hmac
import json
import math
from pathlib import Path
import secrets
import time
from typing import Any
import uuid

DEFAULT_ARTIFACT_TTL = 1200

# Single process-local signing key shared across all six offline migration pairs.
_ARTIFACT_KEY = secrets.token_bytes(32)


def _canonicalize(value: Any, _seen: set[int]) -> Any:
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, Enum):
        return {"__enum__": f"{type(value).__qualname__}.{value.name}", "value": value.value}
    if isinstance(value, (bytes, bytearray)):
        return {"__bytes_sha256__": hashlib.sha256(value).hexdigest()}
    obj_id = id(value)
    if obj_id in _seen:
        return {"__cycle__": type(value).__qualname__}
    if isinstance(value, dict):
        _seen.add(obj_id)
        try:
            if all(isinstance(k, (str, int, float, bool)) or k is None for k in value.keys()):
                return {
                    ("null" if k is None else str(k)): _canonicalize(v, _seen)
                    for k, v in sorted(value.items(), key=lambda kv: repr(kv[0]))
                }
            return {
                "__dict__": [
                    [_canonicalize(k, _seen), _canonicalize(v, _seen)]
                    for k, v in sorted(value.items(), key=lambda kv: repr(kv[0]))
                ]
            }
        finally:
            _seen.discard(obj_id)
    if isinstance(value, (list, tuple)):
        _seen.add(obj_id)
        try:
            return [_canonicalize(item, _seen) for item in value]
        finally:
            _seen.discard(obj_id)
    if isinstance(value, (set, frozenset)):
        _seen.add(obj_id)
        try:
            return {"__set__": sorted(json.dumps(_canonicalize(i, _seen), sort_keys=True, ensure_ascii=True) for i in value)}
        finally:
            _seen.discard(obj_id)
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        _seen.add(obj_id)
        try:
            return {
                "__dataclass__": type(value).__qualname__,
                **{f.name: _canonicalize(getattr(value, f.name), _seen) for f in dataclasses.fields(value)},
            }
        finally:
            _seen.discard(obj_id)
    if hasattr(value, "to_dict"):
        _seen.add(obj_id)
        try:
            return _canonicalize(value.to_dict(), _seen)
        finally:
            _seen.discard(obj_id)
    return {"__repr__": repr(value)}


def canonical_digest(value: Any) -> str:
    """Return deterministic SHA-256 hex digest over canonical JSON serialization."""
    normalized = _canonicalize(value, set())
    encoded = json.dumps(
        normalized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def command_text(commands: list[str] | tuple[str, ...], *, trailing_newline: bool = True) -> str:
    """Render command lines to deterministic UTF-8 text."""
    text = "\n".join(commands)
    if trailing_newline and commands:
        return text + "\n"
    return text


def command_sha256(commands: list[str] | tuple[str, ...], *, trailing_newline: bool = True) -> str:
    """Compute SHA-256 hex digest over exact rendered UTF-8 command bytes."""
    return hashlib.sha256(command_text(commands, trailing_newline=trailing_newline).encode("utf-8")).hexdigest()


def sign_artifact(body: dict[str, Any]) -> str:
    """Compute HMAC-SHA256 signature over the canonical JSON digest of an artifact body."""
    return hmac.new(_ARTIFACT_KEY, canonical_digest(body).encode("ascii"), hashlib.sha256).hexdigest()


def build_signed_artifact(
    *,
    pair: dict[str, str],
    source_digest: str,
    draft_digest: str | None,
    planning_scope: str,
    selected_groups: list[str] | tuple[str, ...],
    commands: tuple[str, ...] | list[str],
    report: dict[str, Any],
    is_partial: bool,
    envelope_type: str | None = None,
    ttl_seconds: float = DEFAULT_ARTIFACT_TTL,
    trailing_newline: bool = True,
    artifact_id: str | None = None,
    extra_fields: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Construct, sign, and verify an offline migration artifact envelope."""
    cmd_list = list(commands)
    cmd_sha = command_sha256(cmd_list, trailing_newline=trailing_newline)
    resolved_envelope_type = envelope_type or (pair["pair_id"] + "_artifact_v2")
    final_report = {
        **pair,
        **report,
        "source_digest": source_digest,
        "draft_digest": draft_digest,
        "planning_scope": planning_scope,
        "selected_groups": list(selected_groups),
        "command_count": len(cmd_list),
        "command_sha256": cmd_sha,
        "workflow_mode": "OFFLINE_EXPORT",
        "destination_verified": False,
        "deployment_available": False,
    }
    artifact: dict[str, Any] = {
        "envelope_type": resolved_envelope_type,
        **pair,
        "artifact_id": artifact_id or uuid.uuid4().hex,
        "source_digest": source_digest,
        "draft_digest": draft_digest,
        "planning_scope": planning_scope,
        "selected_groups": list(selected_groups),
        "commands": cmd_list,
        "command_count": len(cmd_list),
        "command_sha256": cmd_sha,
        "deployment_available": False,
        "destination_verified": False,
        "is_partial": bool(is_partial),
        "expires_at": time.time() + ttl_seconds,
        "report": final_report,
    }
    if extra_fields:
        for key, value in extra_fields.items():
            if key not in artifact:
                artifact[key] = value
    artifact["signature"] = sign_artifact(artifact)
    return verify_artifact(
        artifact,
        pair=pair,
        envelope_type=resolved_envelope_type,
        trailing_newline=trailing_newline,
    )


def verify_artifact(
    artifact: Any,
    *,
    pair: dict[str, str] | None = None,
    envelope_type: str | None = None,
    trailing_newline: bool = True,
) -> dict[str, Any]:
    """Authenticate an HMAC-signed offline migration artifact and its command/report bindings."""
    if not isinstance(artifact, dict):
        raise ValueError("An offline migration artifact is required")
    if envelope_type is not None and artifact.get("envelope_type") != envelope_type:
        raise ValueError("Artifact envelope type does not match this pair")
    if pair is not None and any(artifact.get(k) != v for k, v in pair.items()):
        raise ValueError("Artifact pair metadata does not match this pair")

    signature = artifact.get("signature")
    body = {k: v for k, v in artifact.items() if k != "signature"}
    if not isinstance(signature, str) or not hmac.compare_digest(signature, sign_artifact(body)):
        raise ValueError("Artifact signature is invalid")

    expiry = artifact.get("expires_at")
    commands = artifact.get("commands")
    report = artifact.get("report")
    if (
        type(expiry) not in {int, float}
        or not math.isfinite(expiry)
        or time.time() >= expiry
        or not isinstance(commands, list)
        or any(not isinstance(line, str) for line in commands)
        or not isinstance(report, dict)
        or artifact.get("deployment_available") is not False
        or artifact.get("destination_verified") is not False
        or not artifact.get("source_digest")
        or report.get("source_digest") != artifact["source_digest"]
        or report.get("draft_digest") != artifact.get("draft_digest")
        or (pair is not None and any(report.get(k) != v for k, v in pair.items()))
    ):
        raise ValueError("Artifact source or expiry is invalid")

    actual_sha = command_sha256(commands, trailing_newline=trailing_newline)
    if (
        artifact.get("command_count") != len(commands)
        or artifact.get("command_sha256") != actual_sha
        or report.get("command_sha256") != actual_sha
    ):
        raise ValueError("Artifact command digest is invalid")
    return artifact


def write_artifact_files(
    artifact: dict[str, Any],
    output: str | Path,
    *,
    pair: dict[str, str],
    filename: str,
    envelope_type: str | None = None,
    trailing_newline: bool = True,
    partial_suffix: bool = True,
) -> Path:
    """Verify and write an artifact's commands and migration_report.json to output directory."""
    verify_artifact(
        artifact,
        pair=pair,
        envelope_type=envelope_type or (pair["pair_id"] + "_artifact_v2"),
        trailing_newline=trailing_newline,
    )
    folder = Path(output)
    folder.mkdir(parents=True, exist_ok=True)
    stem, dot, ext = filename.partition(".")
    out_name = f"{stem}_partial{dot}{ext}" if partial_suffix and artifact.get("is_partial") else filename
    (folder / out_name).write_bytes(command_text(artifact["commands"], trailing_newline=trailing_newline).encode("utf-8"))
    (folder / "migration_report.json").write_text(
        json.dumps(artifact["report"], ensure_ascii=False, sort_keys=True, indent=2) + "\n",
        encoding="utf-8",
    )
    return folder / out_name


__all__ = [
    "DEFAULT_ARTIFACT_TTL",
    "build_signed_artifact",
    "canonical_digest",
    "command_sha256",
    "command_text",
    "sign_artifact",
    "verify_artifact",
    "write_artifact_files",
]
