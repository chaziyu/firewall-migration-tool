"""Parameterized HMAC artifact integrity tests across all six migration pairs."""

from __future__ import annotations

import copy
import time

import pytest

from fwmigrate.conversion.artifact import build_signed_artifact, verify_artifact

PAIRS = (
    {"pair_id": "fortigate_to_palo_alto", "source_vendor": "fortigate", "target_vendor": "palo_alto", "target_version": "11.1"},
    {"pair_id": "palo_alto_to_fortigate", "source_vendor": "palo_alto", "target_vendor": "fortigate", "target_version": "7.4.6"},
    {"pair_id": "cisco_asa_to_fortigate", "source_vendor": "cisco_asa", "target_vendor": "fortigate", "target_version": "7.4.6"},
    {"pair_id": "cisco_asa_to_palo_alto", "source_vendor": "cisco_asa", "target_vendor": "palo_alto", "target_version": "11.1"},
    {"pair_id": "checkpoint_to_fortigate", "source_vendor": "checkpoint", "target_vendor": "fortigate", "target_version": "7.4.6"},
    {"pair_id": "checkpoint_to_palo_alto", "source_vendor": "checkpoint", "target_vendor": "palo_alto", "target_version": "11.1"},
)


def _make_artifact(pair: dict[str, str], *, ttl_seconds: float = 1200) -> dict:
    return build_signed_artifact(
        pair=pair,
        source_digest="src-digest-abc",
        draft_digest="draft-digest-123",
        planning_scope="full",
        selected_groups=["item:1"],
        commands=["set hostname fw01"],
        report={"plan_status": "READY"},
        is_partial=False,
        ttl_seconds=ttl_seconds,
    )


@pytest.mark.parametrize("pair", PAIRS, ids=lambda p: p["pair_id"])
def test_artifact_roundtrip_and_tamper_rejection(pair: dict[str, str]) -> None:
    artifact = _make_artifact(pair)
    verified = verify_artifact(artifact, pair=pair, envelope_type=pair["pair_id"] + "_artifact_v2")
    assert verified["deployment_available"] is False
    assert verified["destination_verified"] is False
    assert verified["command_count"] == 1

    # Tamper commands
    tampered = copy.deepcopy(artifact)
    tampered["commands"] = ["set hostname evil"]
    with pytest.raises(ValueError, match="signature"):
        verify_artifact(tampered, pair=pair)

    # Tamper selected_groups
    tampered_sel = copy.deepcopy(artifact)
    tampered_sel["selected_groups"] = ["item:2"]
    with pytest.raises(ValueError, match="signature"):
        verify_artifact(tampered_sel, pair=pair)

    # Wrong pair metadata
    wrong_pair = {**pair, "target_version": "9.9.9"}
    with pytest.raises(ValueError):
        verify_artifact(artifact, pair=wrong_pair)

    # Wrong source digest
    tampered_src = copy.deepcopy(artifact)
    tampered_src["source_digest"] = "different-source"
    with pytest.raises(ValueError, match="signature"):
        verify_artifact(tampered_src, pair=pair)

    # Wrong report command_sha256
    tampered_rep = copy.deepcopy(artifact)
    tampered_rep["report"]["command_sha256"] = "0" * 64
    with pytest.raises(ValueError, match="signature"):
        verify_artifact(tampered_rep, pair=pair)

    # Expired artifact
    with pytest.raises(ValueError, match="expiry"):
        _make_artifact(pair, ttl_seconds=-10)

    # Re-verify expired after mutating expires_at
    expired = copy.deepcopy(artifact)
    expired["expires_at"] = time.time() - 5
    with pytest.raises(ValueError, match="signature"):
        verify_artifact(expired, pair=pair)
