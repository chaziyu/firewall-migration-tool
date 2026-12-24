from pathlib import Path
import subprocess
import sys

import pytest
import yaml

pytestmark = pytest.mark.packaging

from scripts.acceptance.validate_desktop_acceptance_evidence import REQUIRED_OUTCOMES, validate_evidence


ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/release-desktop.yml"


def test_release_workflow_requires_smoke_verification_before_manifest_sign_or_publish() -> None:
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    job = workflow["jobs"]["build-desktop"]
    steps = job["steps"]
    names = [step.get("name") for step in steps]
    smoke_index = names.index("Run minimal desktop smoke verification")
    smoke = steps[smoke_index]
    assert names.index("Build Windows installer") < names.index("Sign Windows installer") < smoke_index
    assert smoke_index < names.index("Generate SHA256SUMS.txt after installer signing")
    assert smoke_index < names.index("Sign release manifest")
    assert smoke_index < names.index("Verify signed manifest with the Windows updater")
    assert workflow["jobs"]["publish-release"]["needs"] == ["check-release", "build-desktop", "build-static-web"]
    assert workflow["jobs"]["build-desktop"]["needs"] == "check-release"
    assert "Recheck tag and publish GitHub Release" in str(workflow["jobs"]["publish-release"])
    assert "WINDOWS_CERTIFICATE_PFX_BASE64" not in str(job.get("env", {}))
    assert "UPDATE_MANIFEST_PRIVATE_KEY_PEM" not in str(job.get("env", {}))
    assert "secrets." not in str(smoke.get("env", {}))
    assert "UPDATE_MANIFEST_PRIVATE_KEY_PEM" not in str(smoke)
    assert "WINDOWS_CERTIFICATE" not in str(smoke)
    assert "desktop_smoke.py" in smoke["run"]
    assert any(name and "Check WebView2 runtime" in name for name in names)
    assert names.index("Remove signing identity before smoke verification") < smoke_index


def test_only_manifest_signing_receives_v2_secret_without_legacy_fallback() -> None:
    source = WORKFLOW.read_text(encoding="utf-8")
    steps = yaml.safe_load(source)["jobs"]["build-desktop"]["steps"]
    signing = next(step for step in steps if step.get("name") == "Sign release manifest")
    assert signing["env"]["UPDATE_MANIFEST_PRIVATE_KEY_PEM"] == "${{ secrets.UPDATE_MANIFEST_PRIVATE_KEY_PEM_V2 }}"
    assert source.count("secrets.UPDATE_MANIFEST_PRIVATE_KEY_PEM") == 1


def test_regression_workflow_runs_full_packaged_acceptance_on_manual_dispatch() -> None:
    workflows = WORKFLOW.parent
    regression = yaml.safe_load((workflows / "regression.yml").read_text(encoding="utf-8"))
    triggers = regression.get("on", regression.get(True))
    assert list(triggers.keys()) == ["workflow_dispatch"]
    assert set(triggers["workflow_dispatch"]["inputs"]["scope"]["options"]) == {
        "all", "backend", "native", "fallback", "frontend", "desktop", "docker", "performance",
    }
    assert set(regression["jobs"]) == {
        "backend", "native", "fallback", "frontend", "desktop", "docker", "performance",
    }
    desktop_steps = regression["jobs"]["desktop"]["steps"]
    upload = next(step for step in desktop_steps if step.get("uses") == "actions/upload-artifact@v4")
    validate = next(step for step in desktop_steps if "validate_desktop_acceptance_evidence.py" in str(step.get("run", "")))
    assert upload["if"] == "always()"
    assert upload["with"]["if-no-files-found"] == "error"
    assert validate["if"] == "always()"
    assert "steps.package-acceptance.outcome" in str(validate)
    assert regression["permissions"]["contents"] == "read"
    assert workflow_timeout(yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))) >= 90
    assert yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]["publish-release"]["permissions"]["contents"] == "write"


def workflow_timeout(workflow: dict) -> int:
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


def test_release_triggers_and_signing_are_restricted_to_main() -> None:
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    # PyYAML uses YAML 1.1 and parses the unquoted 'on' key as True.
    triggers = workflow.get("on", workflow.get(True))
    assert set(triggers) == {"push", "workflow_dispatch"}
    assert triggers["push"]["branches"] == ["main"]
    assert "pyproject.toml" in triggers["push"]["paths"]
    assert triggers["workflow_dispatch"]["inputs"]["action"]["default"] == "build"
    assert "github.ref == 'refs/heads/main'" in workflow["jobs"]["publish-release"]["if"]
    check = next(step for step in workflow["jobs"]["check-release"]["steps"] if step.get("id") == "meta")
    assert check["env"]["RELEASE_ACTION"] == "${{ github.event_name == 'push' && 'publish' || inputs.action }}"
    assert 'should_build=false' in check["run"]
    assert 'git ls-remote --exit-code' in check["run"]
    build = next(step for step in workflow["jobs"]["build-desktop"]["steps"] if step.get("name") == "Build Windows installer")
    assert "inputs.mode || 'production'" in build["run"]
    static = yaml.safe_load((WORKFLOW.parent / "build-static-web.yml").read_text(encoding="utf-8"))
    assert "github.workflow" in static["concurrency"]["group"]
    steps = workflow["jobs"]["build-desktop"]["steps"]
    for name in ("Prepare optional signing identity", "Sign Windows installer", "Sign release manifest"):
        step = next(step for step in steps if step.get("name") == name)
        assert step["if"] == "github.ref == 'refs/heads/main'"


def test_workflows_operate_independently_without_cross_workflow_polling() -> None:
    workflows = WORKFLOW.parent
    assert not (workflows / "full-regression.yml").exists()
    release = yaml.safe_load((workflows / "release-desktop.yml").read_text(encoding="utf-8"))
    assert set(release["jobs"]) == {"check-release", "build-desktop", "build-static-web", "publish-release"}

    ci = yaml.safe_load((workflows / "ci.yml").read_text(encoding="utf-8"))
    assert set(ci["jobs"]) == {"validate", "checkpoint-native"}

    assert not (workflows / "build-docker.yml").exists()
    assert not (workflows / "documentation.yml").exists()
    assert "scripts.audits.audit_documentation" in str(ci["jobs"]["validate"])
    assert release["jobs"]["build-static-web"]["uses"] == "./.github/workflows/build-static-web.yml"
    assert release["jobs"]["build-static-web"]["with"]["pack_zip"] is True
    assert "Verify static ZIP checksum" in str(release["jobs"]["publish-release"])


def test_publish_release_uses_powershell_on_ubuntu() -> None:
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    job = workflow["jobs"]["publish-release"]
    step = next(step for step in job["steps"] if step.get("name") == "Recheck tag and publish GitHub Release")
    assert step["shell"] == "pwsh"
    assert step["run"].startswith("./scripts/release/publish.ps1 ")
    assert step["env"]["GH_TOKEN"] == "${{ github.token }}"
