from pathlib import Path
import subprocess
import sys

import pytest
import yaml

pytestmark = pytest.mark.packaging

from scripts.acceptance.validate_desktop_acceptance_evidence import REQUIRED_OUTCOMES, validate_evidence


ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/release-desktop.yml"


def test_release_workflow_requires_packaged_acceptance_before_manifest_sign_or_publish() -> None:
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    job = workflow["jobs"]["build-desktop"]
    steps = job["steps"]
    names = [step.get("name") for step in steps]
    acceptance_index = names.index("Run isolated packaged A/B acceptance")
    acceptance = steps[acceptance_index]
    version_index = names.index("Verify production launcher version")
    assert names.index("Build Windows installer") < version_index < names.index("Sign Windows installer") < acceptance_index
    assert "desktop_version.py --verify installer/dist/FirewallMigrationTool/FirewallMigrationTool.exe" in steps[version_index]["run"]
    assert not steps[version_index].get("continue-on-error")
    assert acceptance_index < names.index("Sign release manifest")
    assert acceptance_index < names.index("Verify signed manifest with the Windows updater")
    assert workflow["jobs"]["publish-release"]["needs"] == ["check-release", "verify-ci", "verify-release", "build-desktop"]
    assert workflow["jobs"]["build-desktop"]["needs"] == ["check-release", "verify-ci", "verify-release"]
    assert "Recheck tag and publish GitHub Release" in str(workflow["jobs"]["publish-release"])
    assert acceptance["timeout-minutes"] >= 30
    assert "WINDOWS_CERTIFICATE_PFX_BASE64" not in str(job.get("env", {}))
    assert "UPDATE_MANIFEST_PRIVATE_KEY_PEM" not in str(job.get("env", {}))
    assert "secrets." not in str(acceptance.get("env", {}))
    assert "UPDATE_MANIFEST_PRIVATE_KEY_PEM" not in str(acceptance)
    assert "WINDOWS_CERTIFICATE" not in str(acceptance)
    assert "FWMIGRATE_ACCEPTANCE_STAGE_DIR" in acceptance["env"]
    assert "vswhere.exe" in acceptance["run"]
    assert "vcvars64.bat" in acceptance["run"]
    assert "run_native_manifest_acceptance.py" in acceptance["run"]
    assert any(name and "Check WebView2 runtime" in name for name in names)
    assert names.index("Remove signing identity before synthetic acceptance") < acceptance_index


def test_only_manifest_signing_receives_v2_secret_without_legacy_fallback() -> None:
    source = WORKFLOW.read_text(encoding="utf-8")
    steps = yaml.safe_load(source)["jobs"]["build-desktop"]["steps"]
    signing = next(step for step in steps if step.get("name") == "Sign release manifest")
    assert signing["env"]["UPDATE_MANIFEST_PRIVATE_KEY_PEM"] == "${{ secrets.UPDATE_MANIFEST_PRIVATE_KEY_PEM_V2 }}"
    assert source.count("secrets.UPDATE_MANIFEST_PRIVATE_KEY_PEM") == 1


def test_release_workflow_uploads_evidence_and_validates_even_after_failure() -> None:
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    steps = workflow["jobs"]["build-desktop"]["steps"]
    upload = next(step for step in steps if step.get("name") == "Upload packaged acceptance evidence")
    validate = next(step for step in steps if step.get("name") == "Validate packaged acceptance gate")
    assert upload["if"] == "always()"
    assert upload["uses"] == "actions/upload-artifact@v4"
    assert upload["with"]["if-no-files-found"] == "error"
    assert validate["if"] == "always()"
    assert "steps.package-acceptance.outcome" in str(validate)
    assert "validate_desktop_acceptance_evidence.py" in validate["run"]
    assert job_timeout(workflow) >= 90
    assert workflow["permissions"]["contents"] == "read"
    assert workflow["jobs"]["publish-release"]["permissions"]["contents"] == "write"


def job_timeout(workflow: dict) -> int:
    return int(workflow["jobs"]["build-desktop"]["timeout-minutes"])


def passing_evidence() -> dict:
    return {
        "schema_version": 1,
        "status": "passed",
        "cleanup_status": "cleaned",
        "outcomes": sorted(REQUIRED_OUTCOMES),
    }


def test_acceptance_gate_passes_only_complete_success_evidence() -> None:
    assert validate_evidence(passing_evidence(), "success") == []


def test_acceptance_gate_fails_closed_for_skipped_failed_or_incomplete_results() -> None:
    assert validate_evidence(passing_evidence(), "skipped")
    assert validate_evidence(passing_evidence(), "failure")
    missing = passing_evidence()
    missing["outcomes"] = missing["outcomes"][:-1]
    assert validate_evidence(missing, "success")
    failed = passing_evidence()
    failed["status"] = "failed"
    assert validate_evidence(failed, "success")
    assert validate_evidence(None, "success")


def test_acceptance_gate_cli_fails_when_evidence_is_missing(tmp_path: Path) -> None:
    script = ROOT / "scripts/acceptance/validate_desktop_acceptance_evidence.py"
    result = subprocess.run(
        [sys.executable, str(script), "--evidence-dir", str(tmp_path), "--step-outcome", "skipped"],
        capture_output=True, check=False, text=True,
    )

    assert result.returncode == 1
    assert "expected exactly one" in result.stderr
