"""Verify module-based and direct-file invocation of repository scripts."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize(
    ("module_name", "script_rel"),
    [
        ("scripts.acceptance.desktop_smoke", "scripts/acceptance/desktop_smoke.py"),
        ("scripts.acceptance.docker_image_smoke", "scripts/acceptance/docker_image_smoke.py"),
        ("scripts.acceptance.run_native_manifest_acceptance", "scripts/acceptance/run_native_manifest_acceptance.py"),
        ("scripts.acceptance.validate_desktop_acceptance_evidence", "scripts/acceptance/validate_desktop_acceptance_evidence.py"),
        ("scripts.audits.audit_fortigate_coverage", "scripts/audits/audit_fortigate_coverage.py"),
        ("scripts.audits.audit_juniper_coverage", "scripts/audits/audit_juniper_coverage.py"),
        ("scripts.audits.audit_documentation", "scripts/audits/audit_documentation.py"),
        ("scripts.audits.audit_backend_structure", "scripts/audits/audit_backend_structure.py"),
        ("scripts.benchmarks.benchmark_excel_exports", "scripts/benchmarks/benchmark_excel_exports.py"),
        ("scripts.benchmarks.benchmark_fortigate_topology_scaling", "scripts/benchmarks/benchmark_fortigate_topology_scaling.py"),
        ("scripts.benchmarks.benchmark_e2e", "scripts/benchmarks/benchmark_e2e.py"),
        ("scripts.browser.stress_upload", "scripts/browser/stress_upload.py"),
        ("scripts.build.build_native_exts", "scripts/build/build_native_exts.py"),
        ("scripts.build.build_nuitka_modules", "scripts/build/build_nuitka_modules.py"),
        ("scripts.build.verify_native_runtime", "scripts/build/verify_native_runtime.py"),
        ("scripts.desktop_launcher", "scripts/desktop_launcher.py"),
        ("scripts.desktop_server", "scripts/desktop_server.py"),
        ("scripts.desktop_version", "scripts/desktop_version.py"),
        ("scripts.release.check_version", "scripts/release/check_version.py"),
        ("scripts.release.generate_checksums", "scripts/release/generate_checksums.py"),
        ("scripts.release.validate_release", "scripts/release/validate_release.py"),
    ],
)
def test_scripts_support_module_and_direct_file_help(module_name: str, script_rel: str) -> None:
    mod_proc = subprocess.run(
        [sys.executable, "-m", module_name, "--help"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert mod_proc.returncode == 0, f"-m {module_name} failed: {mod_proc.stderr or mod_proc.stdout}"

    direct_proc = subprocess.run(
        [sys.executable, script_rel, "--help"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert direct_proc.returncode == 0, f"{script_rel} failed: {direct_proc.stderr or direct_proc.stdout}"


def test_importing_script_metadata_modules_has_no_execution_or_web_side_effects() -> None:
    # Build, release, acceptance, and version metadata scripts must not initialize any backend packages.
    metadata_code = "\n".join((
        "import subprocess, sys",
        "def _fail(*args, **kwargs): raise AssertionError('Unexpected subprocess on import')",
        "subprocess.run = _fail",
        "import scripts.acceptance.desktop_smoke",
        "import scripts.acceptance.validate_desktop_acceptance_evidence",
        "import scripts.build.build_native_exts",
        "import scripts.build.build_nuitka_modules",
        "import scripts.build.verify_native_runtime",
        "import scripts.desktop_version",
        "import scripts.release.check_version",
        "import scripts.release.validate_release",
        "assert 'fwmigrate' not in sys.modules",
        "assert not [m for m in sys.modules if m.startswith('fwmigrate.')]",
    ))
    proc_meta = subprocess.run(
        [sys.executable, "-c", metadata_code],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_meta.returncode == 0, proc_meta.stderr or proc_meta.stdout

    # Desktop entry points and benchmark orchestrators must not eagerly import Flask web/CLI/vendor modules.
    runner_code = "\n".join((
        "import subprocess, sys",
        "def _fail(*args, **kwargs): raise AssertionError('Unexpected subprocess on import')",
        "subprocess.run = _fail",
        "import scripts.benchmarks.benchmark_excel_exports",
        "import scripts.benchmarks.benchmark_fortigate_topology_scaling",
        "import scripts.desktop_launcher",
        "import scripts.desktop_server",
        "blocked = [m for m in ('fwmigrate.web', 'fwmigrate.main', 'fwmigrate.vendors') if m in sys.modules]",
        "assert not blocked, blocked",
    ))
    proc_runner = subprocess.run(
        [sys.executable, "-c", runner_code],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_runner.returncode == 0, proc_runner.stderr or proc_runner.stdout
