"""Fail closed unless the full disposable Windows desktop acceptance passed."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys


REQUIRED_OUTCOMES = frozenset({
    "interactive_windows_session",
    "native_desktop_state_and_dialog_cancellation",
    "native_atomic_transfer_verified",
    "native_window_geometry_restored",
    "native_backend_recovery_verified",
    "webview_security_settings_verified",
    "package_a_built",
    "package_b_built",
    "package_c_built",
    "isolated_a_installed",
    "signed_b_healthy",
    "invalid_signature_rejected",
    "tampered_manifest_rejected",
    "unrelated_key_rejected",
    "same_size_installer_tamper_rejected",
    "interrupted_install_recovered",
    "single_launcher_backend_after_recovery",
    "failed_health_rolled_back",
    "registry_version_restored",
    "restored_a_api_ready",
    "native_verifier_valid_and_negative_cases",
    "webview_profiles_deleted",
    "isolated_ephemeral_test_key_used",
})


def validate_evidence(data: object, step_outcome: str) -> list[str]:
    errors: list[str] = []
    if step_outcome != "success":
        errors.append(f"acceptance step outcome was {step_outcome!r}, expected 'success'")
    if not isinstance(data, dict):
        return errors + ["evidence root must be a JSON object"]
    if data.get("schema_version") != 1:
        errors.append("unsupported or missing evidence schema_version")
    if data.get("status") != "passed":
        errors.append(f"evidence status was {data.get('status')!r}, expected 'passed'")
    if data.get("cleanup_status") != "cleaned":
        errors.append("disposable application, registration, or state cleanup was not verified")
    outcomes = data.get("outcomes")
    if not isinstance(outcomes, list) or any(not isinstance(item, str) for item in outcomes):
        errors.append("evidence outcomes must be a list of outcome codes")
        outcomes = []
    missing = sorted(REQUIRED_OUTCOMES - set(outcomes))
    if missing:
        errors.append("missing required outcomes: " + ", ".join(missing))
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence-dir", type=Path, required=True)
    parser.add_argument("--step-outcome", required=True)
    args = parser.parse_args()
    files = sorted(args.evidence_dir.glob("*.json")) if args.evidence_dir.is_dir() else []
    if len(files) != 1:
        print(f"FAIL: expected exactly one packaged acceptance evidence file; found {len(files)}.", file=sys.stderr)
        return 1
    try:
        data = json.loads(files[0].read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"FAIL: acceptance evidence could not be read ({type(exc).__name__}).", file=sys.stderr)
        return 1
    errors = validate_evidence(data, args.step_outcome)
    if errors:
        print("FAIL: packaged acceptance gate rejected evidence: " + "; ".join(errors), file=sys.stderr)
        return 1
    print(f"PASS: packaged acceptance evidence contains all {len(REQUIRED_OUTCOMES)} required outcomes.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
