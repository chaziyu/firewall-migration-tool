"""Validate browser-held workspace envelopes and HMAC-signed artifact integrity."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from fwmigrate.conversion.artifact import verify_artifact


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


def verify_artifact_payload(value: Any, *, pair: dict[str, str] | None = None) -> VerifiedArtifactPayload:
    """Authenticate an HMAC-signed migration artifact and its command/report bindings."""
    envelope = verify_envelope(value)
    if not isinstance(envelope.get("artifact_id"), str):
        raise ValueError("A migration artifact is required")
    verified = verify_artifact(
        envelope,
        pair=pair,
        envelope_type=(pair["pair_id"] + "_artifact_v2") if pair else None,
        trailing_newline=False,
    )
    return VerifiedArtifactPayload(tuple(verified["commands"]), verified["report"])
