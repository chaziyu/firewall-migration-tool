"""Validate browser-held workspace envelopes and artifact command integrity."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from typing import Any


@dataclass(frozen=True, slots=True)
class VerifiedArtifactPayload:
    """Generic integrity-checked artifact payload (commands + report) without pair coupling."""

    commands: tuple[str, ...]
    report: dict[str, Any]


def verify_envelope(value: Any) -> dict[str, Any]:
    """Validate that a browser-held workspace envelope is a JSON object."""
    if not isinstance(value, dict):
        raise ValueError("A workspace envelope is required")
    return value


def verify_artifact_payload(value: Any) -> VerifiedArtifactPayload:
    """Validate migration artifact structure, command count, and SHA-256 digest."""
    envelope = verify_envelope(value)
    if not isinstance(envelope.get("artifact_id"), str) or envelope.get("envelope_type") is not None:
        raise ValueError("A migration artifact is required")
    commands = envelope.get("commands")
    if not isinstance(commands, list) or any(not isinstance(item, str) for item in commands):
        raise ValueError("Artifact commands must be an array of strings")
    report = envelope.get("report")
    if not isinstance(report, dict):
        raise ValueError("A migration artifact is required")
    digest = hashlib.sha256("\n".join(commands).encode("utf-8")).hexdigest()
    if (
        envelope.get("command_count") != len(commands)
        or envelope.get("command_sha256") != digest
        or report.get("command_sha256") != digest
    ):
        raise ValueError("Artifact command count or SHA-256 does not match")
    return VerifiedArtifactPayload(tuple(commands), report)
