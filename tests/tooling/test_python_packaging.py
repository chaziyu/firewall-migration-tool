"""Regression tests for Python setuptools package discovery and wheel contents."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tomllib
import zipfile
from pathlib import Path

import pytest
from setuptools import find_packages

pytestmark = pytest.mark.packaging

REPO_ROOT = Path(__file__).resolve().parents[2]
PYPROJECT_PATH = REPO_ROOT / "pyproject.toml"
LIFECYCLE_CATALOGS = (
    "cisco_asa_lifecycle.json",
    "fortigate_lifecycle.json",
    "fortios_supported_models.json",
    "paloalto_lifecycle.json",
)


def _load_pyproject() -> dict:
    return tomllib.loads(PYPROJECT_PATH.read_text(encoding="utf-8"))


def test_pyproject_restricts_package_discovery_to_fwmigrate() -> None:
    config = _load_pyproject()
    find_cfg = config["tool"]["setuptools"]["packages"]["find"]
    assert find_cfg == {
        "where": ["src"],
        "include": ["fwmigrate", "fwmigrate.*"],
        "namespaces": False,
    }
    assert config["tool"]["setuptools"]["package-data"] == {
        "fwmigrate": ["analysis/maintenance/lifecycle_data/*.json"],
    }


def test_setuptools_package_discovery_excludes_frontend_and_node_modules() -> None:
    config = _load_pyproject()
    find_cfg = config["tool"]["setuptools"]["packages"]["find"]
    assert find_cfg["namespaces"] is False
    discovered = sorted(
        find_packages(
            where=str(REPO_ROOT / find_cfg["where"][0]),
            include=find_cfg["include"],
        )
    )

    assert discovered, "Expected setuptools to discover fwmigrate packages"
    assert all(pkg == "fwmigrate" or pkg.startswith("fwmigrate.") for pkg in discovered), discovered
    assert "fwmigrate.analysis.maintenance.lifecycle_data" not in discovered
    assert not any(
        pkg.startswith(("frontend", "scripts")) or "node_modules" in pkg or "flatted" in pkg
        for pkg in discovered
    )

    expected_core_packages = {
        "fwmigrate",
        "fwmigrate.analysis",
        "fwmigrate.analysis.maintenance",
        "fwmigrate.analysis.objects",
        "fwmigrate.application",
        "fwmigrate.collection",
        "fwmigrate.conversion",
        "fwmigrate.conversion.fortigate_to_juniper_srx.planning",
        "fwmigrate.extraction",
        "fwmigrate.infrastructure",
        "fwmigrate.native_runtime",
        "fwmigrate.sanitization",
        "fwmigrate.source_reporting",
        "fwmigrate.vendors.fortigate",
        "fwmigrate.vendors.fortigate.extraction",
        "fwmigrate.vendors.fortigate.fortios",
        "fwmigrate.vendors.fortigate.model",
        "fwmigrate.vendors.fortigate.relationships",
        "fwmigrate.vendors.fortigate.security",
        "fwmigrate.vendors.fortigate.transform",
        "fwmigrate.vendors.fortigate.validation",
        "fwmigrate.web_api",
        "fwmigrate.web_support",
    }
    assert expected_core_packages.issubset(set(discovered))

    lifecycle_dir = REPO_ROOT / "src" / "fwmigrate" / "analysis" / "maintenance" / "lifecycle_data"
    assert sorted(p.name for p in lifecycle_dir.glob("*.json")) == list(LIFECYCLE_CATALOGS)


def test_built_wheel_excludes_frontend_and_includes_lifecycle_data(tmp_path: Path) -> None:
    project_dir = tmp_path / "pkg"
    project_dir.mkdir()
    shutil.copy2(PYPROJECT_PATH, project_dir / "pyproject.toml")
    shutil.copy2(REPO_ROOT / "README.md", project_dir / "README.md")

    # Populate representative backend package tree + lifecycle catalogs.
    fw_dir = project_dir / "src" / "fwmigrate"
    (fw_dir / "analysis" / "maintenance" / "lifecycle_data").mkdir(parents=True)
    (fw_dir / "infrastructure").mkdir(parents=True)
    (fw_dir / "__init__.py").write_text('"""Test root package."""\n', encoding="utf-8")
    (fw_dir / "main.py").write_text("def cli():\n    return 0\n", encoding="utf-8")
    (fw_dir / "analysis" / "__init__.py").write_text("", encoding="utf-8")
    (fw_dir / "analysis" / "maintenance" / "__init__.py").write_text("", encoding="utf-8")
    (fw_dir / "infrastructure" / "__init__.py").write_text("", encoding="utf-8")
    (fw_dir / "infrastructure" / "artifact_storage.py").write_text("VALUE = 1\n", encoding="utf-8")
    real_lc_dir = REPO_ROOT / "src" / "fwmigrate" / "analysis" / "maintenance" / "lifecycle_data"
    for name in LIFECYCLE_CATALOGS:
        shutil.copy2(real_lc_dir / name, fw_dir / "analysis" / "maintenance" / "lifecycle_data" / name)

    # Simulate frontend workspace + Node.js Python helper (e.g. flatted/python/flatted.py).
    flatted_dir = project_dir / "src" / "frontend" / "node_modules" / "flatted" / "python"
    flatted_dir.mkdir(parents=True)
    (flatted_dir / "flatted.py").write_text("def parse(x):\n    return x\n", encoding="utf-8")
    (project_dir / "src" / "frontend" / "dist").mkdir(parents=True)
    (project_dir / "src" / "frontend" / "dist" / "asset.py").write_text("X = 1\n", encoding="utf-8")

    out_dir = tmp_path / "out"
    out_dir.mkdir()
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            f"from setuptools import build_meta; print(build_meta.build_wheel({str(out_dir)!r}))",
        ],
        cwd=project_dir,
        capture_output=True,
        text=True,
        check=True,
    )
    wheel_name = proc.stdout.strip().splitlines()[-1]
    wheel_path = out_dir / wheel_name
    assert wheel_path.is_file()

    with zipfile.ZipFile(wheel_path) as zf:
        entries = zf.namelist()

    top_dirs = {entry.split("/", 1)[0] for entry in entries}
    assert all(d == "fwmigrate" or d.endswith(".dist-info") for d in top_dirs), top_dirs
    assert not any(
        entry.startswith("frontend/") or "node_modules" in entry or "flatted" in entry
        for entry in entries
    ), entries
    assert "fwmigrate/main.py" in entries
    assert "fwmigrate/infrastructure/artifact_storage.py" in entries
    for name in LIFECYCLE_CATALOGS:
        assert f"fwmigrate/analysis/maintenance/lifecycle_data/{name}" in entries
