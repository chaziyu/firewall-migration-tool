from pathlib import Path
import subprocess
import sys

import pytest
import yaml

pytestmark = pytest.mark.packaging

from scripts.acceptance.validate_desktop_acceptance_evidence import REQUIRED_OUTCOMES, validate_evidence


ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github/workflows"


def test_local_publisher_requires_smoke_and_signing_before_publication() -> None:
    source = (ROOT / "scripts/release/publish_local.ps1").read_text(encoding="utf-8")
    assert source.index("desktop_smoke.py") < source.index("generate_checksums.py")
    assert source.index("generate_checksums.py") < source.index("sign_release_manifest.py")
    assert source.index("sign_release_manifest.py") < source.index("scripts.release.publish_local_release")
    assert "validate_release.py" in source
    assert "Missing UPDATE_MANIFEST_PRIVATE_KEY_PEM" in source
    assert "Remove-Item Env:UPDATE_MANIFEST_PRIVATE_KEY_PEM" in source


def test_regression_workflow_runs_full_packaged_acceptance_on_manual_dispatch() -> None:
    workflows = WORKFLOWS
    regression = yaml.safe_load((workflows / "regression.yml").read_text(encoding="utf-8"))
    triggers = regression.get("on", regression.get(True))
    assert list(triggers.keys()) == ["workflow_dispatch"]
    assert set(triggers["workflow_dispatch"]["inputs"]["scope"]["options"]) == {
        "all", "backend", "native", "frontend", "desktop", "performance", "release",
    }
    assert set(regression["jobs"]) == {
        "backend", "native", "frontend", "desktop", "performance", "release",
    }
    desktop_steps = regression["jobs"]["desktop"]["steps"]
    upload = next(step for step in desktop_steps if str(step.get("uses", "")).startswith("actions/upload-artifact@"))
    validate = next(step for step in desktop_steps if "validate_desktop_acceptance_evidence.py" in str(step.get("run", "")))
    assert upload["if"] == "always()"
    assert upload["with"]["if-no-files-found"] == "error"
    assert validate["if"] == "always()"
    assert "steps.package-acceptance.outcome" in str(validate)
    assert regression["permissions"]["contents"] == "read"
    assert regression["jobs"]["desktop"]["timeout-minutes"] >= 90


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


def test_ci_pages_and_scoped_ftd_gate_triggers() -> None:
    def read(name):
        workflow = yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))
        return workflow, workflow.get("on", workflow.get(True))

    assert {p.name for p in WORKFLOWS.glob("*.yml")} == {
        "ci.yml", "cloudflare.yml", "build-static-web.yml", "regression.yml", "refresh-lifecycle.yml",
        "ftd-model-phase-gate.yml",
    }
    ci, triggers = read("ci.yml")
    assert set(triggers) == {"push", "pull_request", "workflow_dispatch"}
    assert set(ci["jobs"]) == {"validate"}
    steps = ci["jobs"]["validate"]["steps"]
    assert [step["run"] for step in steps if "run" in step] == [
        "python -m pip install --no-cache-dir pyyaml",
        "python -m compileall -q src tests scripts",
        "python scripts/testing/validate_repository.py",
    ]
    cloudflare, triggers = read("cloudflare.yml")
    assert set(triggers) == {"push", "workflow_dispatch"}
    assert triggers["push"]["branches"] == ["main"]
    assert cloudflare["jobs"]["build"]["uses"] == "./.github/workflows/build-static-web.yml"
    assert cloudflare["jobs"]["build"]["with"]["pack_zip"] is False
    assert cloudflare["jobs"]["build"]["with"]["upload_deploy_artifact"] is True
    _, triggers = read("build-static-web.yml")
    assert set(triggers) == {"pull_request", "workflow_dispatch", "workflow_call"}
    _, triggers = read("refresh-lifecycle.yml")
    assert set(triggers) == {"pull_request", "workflow_dispatch"}
    ftd_gate, triggers = read("ftd-model-phase-gate.yml")
    assert set(triggers) == {"pull_request", "workflow_dispatch"}
    assert triggers["pull_request"]["branches"] == ["main"]
    assert "refactor/fmc-source-architecture" in ftd_gate["jobs"]["baseline"]["if"]
    regression, triggers = read("regression.yml")
    assert set(triggers) == {"workflow_dispatch"}
    assert "scripts.audits.audit_documentation" in str(regression["jobs"]["backend"])
    assert "pytest -m parity" in str(regression["jobs"]["native"])
    assert "fallback" not in regression["jobs"]
