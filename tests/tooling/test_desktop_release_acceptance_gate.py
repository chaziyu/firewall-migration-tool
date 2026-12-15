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
    assert workflow["jobs"]["publish-release"]["needs"] == ["check-release", "verify-ci", "verify-performance", "build-desktop"]
    assert workflow["jobs"]["build-desktop"]["needs"] == ["check-release", "verify-ci", "verify-performance"]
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


def test_update_wait_reports_terminal_failure_and_saves_evidence(tmp_path, monkeypatch) -> None:
    import json
    from scripts.acceptance import run_native_manifest_acceptance as acceptance

    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    evidence = {}
    evidence_path = tmp_path / "evidence.json"
    monkeypatch.setattr(acceptance, "_ACTIVE_EVIDENCE", evidence)
    monkeypatch.setattr(acceptance, "_ACTIVE_EVIDENCE_PATH", evidence_path)
    attempt = tmp_path / "NativeTest" / "updates" / "attempt"
    attempt.mkdir(parents=True)
    transaction = {
        "state": "failed", "target_version": "0.0.19",
        "failure_stage": "record_waiting_for_shutdown", "setup_exit_code": 0,
    }
    (attempt / "transaction.json").write_text(json.dumps(transaction), encoding="utf-8")
    def unexpected_sleep(_seconds):
        pytest.fail("Terminal transaction failure must not wait for the timeout")
    monkeypatch.setattr(acceptance.time, "sleep", unexpected_sleep)
    with pytest.raises(RuntimeError, match="record_waiting_for_shutdown"):
        acceptance.wait_for_update("NativeTest", "healthy", expected_attempt=attempt)
    assert json.loads(evidence_path.read_text(encoding="utf-8"))["observed_transactions"] == [transaction]


def test_update_wait_only_accepts_interrupted_attempt(tmp_path, monkeypatch) -> None:
    import json
    from scripts.acceptance import run_native_manifest_acceptance as acceptance

    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    updates = tmp_path / "NativeTest" / "updates"
    other = updates / "unrelated"
    expected = updates / "interrupted"
    for attempt in (other, expected):
        attempt.mkdir(parents=True)
        (attempt / "transaction.json").write_text(
            json.dumps({"state": "healthy"}), encoding="utf-8",
        )
    assert acceptance.wait_for_update("NativeTest", "healthy", expected_attempt=expected) == expected


def test_desktop_pull_request_cannot_publish_or_access_signing_steps() -> None:
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    # PyYAML uses YAML 1.1 and parses the unquoted 'on' key as True.
    triggers = workflow.get("on", workflow.get(True))
    assert triggers["pull_request"]["branches"] == ["main"]
    assert "github.ref == 'refs/heads/main'" in workflow["jobs"]["publish-release"]["if"]
    steps = workflow["jobs"]["build-desktop"]["steps"]
    for name in ("Prepare optional signing identity", "Sign Windows installer", "Sign release manifest"):
        step = next(step for step in steps if step.get("name") == name)
        assert step["if"] == "github.ref == 'refs/heads/main'"


def test_desktop_reuses_exact_full_ci_and_only_runs_additional_benchmark() -> None:
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    verify = workflow["jobs"]["verify-ci"]
    assert "uses" not in verify
    assert verify["permissions"] == {"contents": "read", "actions": "read"}
    gate = next(step for step in verify["steps"] if "run" in step)
    assert gate["env"]["CI_CHECKOUT_SHA"] == "${{ needs.check-release.outputs.commit }}"
    assert gate["run"] == "python3 scripts/release/wait_for_full_ci.py"
    assert workflow["jobs"]["verify-performance"]["with"]["performance_only"] is True

    workflows = WORKFLOW.parent
    ci = yaml.safe_load((workflows / "ci.yml").read_text(encoding="utf-8"))
    marker = next(step for step in ci["jobs"]["changes"]["steps"]
                  if step.get("name") == "Upload exact full-CI scope")
    assert marker["with"]["name"] == "ci-full-scope-${{ github.sha }}"
    assert marker["if"] == "steps.detect.outputs.full_release == 'true'"
    gate_source = ci["jobs"]["ci-result"]["steps"][0]["run"]
    assert "required release check" in gate_source
    regression = yaml.safe_load((workflows / "regression.yml").read_text(encoding="utf-8"))
    assert set(regression["jobs"]) == {"full-ci", "performance"}
    assert regression["jobs"]["full-ci"]["if"] == "inputs.performance_only != true"
    legacy = yaml.safe_load((workflows / "full-regression.yml").read_text(encoding="utf-8"))
    triggers = legacy.get("on", legacy.get(True))
    assert "schedule" not in triggers


def test_publish_release_uses_powershell_on_ubuntu() -> None:
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    job = workflow["jobs"]["publish-release"]
    step = next(step for step in job["steps"] if step.get("name") == "Recheck tag and publish GitHub Release")
    assert step["shell"] == "pwsh"
    assert step["run"].startswith("./scripts/release/publish.ps1 ")
    assert step["env"]["GH_TOKEN"] == "${{ github.token }}"
