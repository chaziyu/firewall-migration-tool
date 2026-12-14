"""Architecture boundary tests for Phase 1-2 refactored modules."""

from __future__ import annotations

import ast
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = ROOT / "src"
SCRIPTS_ROOT = ROOT / "scripts"


def _iter_imported_modules(path: Path, package_name: str = "") -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0:
                if node.module:
                    imported.add(node.module)
            elif package_name:
                target = "." * node.level + (node.module or "")
                try:
                    imported.add(importlib.util.resolve_name(target, package_name))
                except ImportError:
                    pass
    return imported


def _package_name_for(path: Path, root: Path) -> str:
    rel = path.relative_to(root).with_suffix("")
    parts = list(rel.parts)
    if parts[-1] == "__init__":
        parts = parts[:-1]
    else:
        parts = parts[:-1]
    return ".".join(parts)


def test_desktop_server_and_runtime_do_not_import_legacy_gui():
    targets = [SCRIPTS_ROOT / "desktop_server.py", *sorted((SCRIPTS_ROOT / "desktop_runtime").glob("*.py"))]
    assert targets, "Expected scripts/desktop_runtime/*.py modules to exist"
    forbidden = ("desktop_launcher", "webview")
    violations: list[str] = []
    for path in targets:
        assert path.exists(), f"Missing desktop runtime file: {path}"
        pkg = _package_name_for(path, SCRIPTS_ROOT) if path.parent != SCRIPTS_ROOT else ""
        for mod in _iter_imported_modules(path, pkg):
            if any(mod == name or mod.startswith(f"{name}.") for name in forbidden):
                violations.append(f"{path.relative_to(ROOT)} imports {mod}")
    assert not violations, f"Desktop runtime must stay decoupled from legacy GUI: {violations}"


def test_decomposed_native_launcher_directories_exist():
    native_root = SCRIPTS_ROOT / "native_launcher"
    expected = [
        native_root / "main.cpp",
        native_root / "app_context.h",
        native_root / "update_helper.cpp",
        native_root / "utilities",
        native_root / "diagnostics",
        native_root / "tasks",
        native_root / "http",
        native_root / "file_transfer",
        native_root / "backend_process",
        native_root / "updater" / "updater_context.h",
        native_root / "webview",
        native_root / "bridge",
        native_root / "window",
    ]
    missing = [str(p.relative_to(ROOT)) for p in expected if not p.exists()]
    assert not missing, f"Missing native launcher decomposed paths: {missing}"


def test_decomposed_backend_packages_exist_and_respect_layer_boundaries():
    packages = [
        "fwmigrate/vendors/fortigate/export/excel_rows",
        "fwmigrate/vendors/palo_alto/export/excel_rows",
        "fwmigrate/vendors/fortigate/web_report",
        "fwmigrate/vendors/fortigate/section_registry",
        "fwmigrate/vendors/fortigate/model/selected_sections",
        "fwmigrate/vendors/palo_alto/schema_registry",
        "fwmigrate/vendors/fortigate/extraction/selected_sections",
        "fwmigrate/vendors/palo_alto/extraction/extended",
        "fwmigrate/vendors/cisco_asa/parser_mpf",
        "fwmigrate/vendors/cisco_asa/parser_handlers",
        "fwmigrate/vendors/fortigate/relationships/references",
        "fwmigrate/vendors/palo_alto/relationships/references",
        "fwmigrate/vendors/palo_alto/source_accounting",
        "fwmigrate/vendors/cisco_ftd/derived",
        "fwmigrate/vendors/cisco_asa/evaluators/vpn_handlers",
        "fwmigrate/collection/checkpoint",
        "fwmigrate/analysis/maintenance",
        "fwmigrate/analysis/traffic",
    ]
    forbidden_prefixes = ("fwmigrate.conversion", "fwmigrate.web_api", "fwmigrate.web_support")
    violations: list[str] = []
    for rel_pkg in packages:
        pkg_dir = SRC_ROOT / rel_pkg
        assert (pkg_dir / "__init__.py").is_file(), f"Missing decomposed package __init__.py: {rel_pkg}"
        py_files = sorted(pkg_dir.glob("*.py"))
        assert len(py_files) >= 2, f"Expected decomposed modules in {rel_pkg}"
        for path in py_files:
            pkg = _package_name_for(path, SRC_ROOT)
            for mod in _iter_imported_modules(path, pkg):
                if any(mod == prefix or mod.startswith(f"{prefix}.") for prefix in forbidden_prefixes):
                    violations.append(f"{path.relative_to(ROOT)} imports {mod}")
    assert not violations, f"Disallowed cross-layer imports in decomposed packages: {violations}"


def test_phase7d_decomposed_module_owners_exist():
    expected = [
        SRC_ROOT / "fwmigrate" / "vendors" / "fortigate" / "web_report" / "builder.py",
        SRC_ROOT / "fwmigrate" / "analysis" / "maintenance" / "contracts.py",
        SRC_ROOT / "fwmigrate" / "analysis" / "maintenance" / "shared.py",
        SRC_ROOT / "fwmigrate" / "vendors" / "fortigate" / "maintenance.py",
        SRC_ROOT / "fwmigrate" / "vendors" / "palo_alto" / "maintenance.py",
        SRC_ROOT / "fwmigrate" / "analysis" / "traffic" / "policy_shared.py",
        SRC_ROOT / "fwmigrate" / "vendors" / "fortigate" / "policy_lookup.py",
        SRC_ROOT / "fwmigrate" / "vendors" / "palo_alto" / "policy_lookup.py",
        SRC_ROOT / "fwmigrate" / "vendors" / "cisco_asa" / "policy_lookup.py",
        SRC_ROOT / "fwmigrate" / "vendors" / "cisco_asa" / "parser_handlers" / "services.py",
        SRC_ROOT / "fwmigrate" / "vendors" / "cisco_asa" / "parser_handlers" / "acl.py",
        SRC_ROOT / "fwmigrate" / "collection" / "checkpoint" / "acquisition.py",
        SRC_ROOT / "fwmigrate" / "collection" / "checkpoint" / "planning.py",
        SRC_ROOT / "fwmigrate" / "vendors" / "fortigate" / "export" / "excel_rows" / "interfaces.py",
        SRC_ROOT / "fwmigrate" / "vendors" / "fortigate" / "export" / "excel_rows" / "routing.py",
        SRC_ROOT / "fwmigrate" / "vendors" / "fortigate" / "export" / "excel_rows" / "topology.py",
        SRC_ROOT / "fwmigrate" / "vendors" / "cisco_ftd" / "derived" / "objects.py",
        SRC_ROOT / "fwmigrate" / "vendors" / "cisco_ftd" / "derived" / "policies.py",
        SRC_ROOT / "fwmigrate" / "vendors" / "cisco_ftd" / "derived" / "topology.py",
    ]
    missing = [str(p.relative_to(ROOT)) for p in expected if not p.exists()]
    assert not missing, f"Missing Phase 7D decomposed modules: {missing}"


def test_phase7f_naming_and_init_facades():
    assert not (SRC_ROOT / "fwmigrate" / "web_support" / "artifact_signing.py").exists()
    offenders: list[str] = []
    for path in list(SRC_ROOT.rglob("*.py")) + list((ROOT / "tests").rglob("*.py")):
        if path == Path(__file__).resolve():
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        if "artifact_signing" in text:
            offenders.append(str(path.relative_to(ROOT)))
    assert not offenders, f"Found obsolete artifact_signing references: {offenders}"

    registry_facades = [
        SRC_ROOT / "fwmigrate" / "vendors" / "fortigate" / "export" / "excel_rows",
        SRC_ROOT / "fwmigrate" / "vendors" / "palo_alto" / "export" / "excel_rows",
        SRC_ROOT / "fwmigrate" / "vendors" / "fortigate" / "extraction" / "selected_sections",
        SRC_ROOT / "fwmigrate" / "vendors" / "palo_alto" / "extraction" / "extended",
    ]
    for pkg in registry_facades:
        init_file = pkg / "__init__.py"
        reg_file = pkg / "registry.py"
        assert reg_file.is_file(), f"Missing registry module in {pkg.relative_to(ROOT)}"
        assert init_file.stat().st_size <= 2048, f"Oversized __init__.py facade: {init_file.relative_to(ROOT)}"


def test_phase7g_scripts_and_docs_organization():
    expected_scripts = [
        SCRIPTS_ROOT / "desktop_launcher.py",
        SCRIPTS_ROOT / "desktop_server.py",
        SCRIPTS_ROOT / "desktop_version.py",
        SCRIPTS_ROOT / "build" / "build_native_exts.py",
        SCRIPTS_ROOT / "build" / "build_nuitka_modules.py",
        SCRIPTS_ROOT / "build" / "verify_native_runtime.py",
        SCRIPTS_ROOT / "benchmarks" / "benchmark_excel_exports.py",
        SCRIPTS_ROOT / "audits" / "audit_juniper_coverage.py",
        SCRIPTS_ROOT / "release" / "sign_release_manifest.py",
        SCRIPTS_ROOT / "acceptance" / "docker_image_smoke.py",
        SCRIPTS_ROOT / "acceptance" / "run_native_manifest_acceptance.py",
        SCRIPTS_ROOT / "acceptance" / "validate_desktop_acceptance_evidence.py",
    ]
    missing_scripts = [str(p.relative_to(ROOT)) for p in expected_scripts if not p.is_file()]
    assert not missing_scripts, f"Missing organized scripts: {missing_scripts}"

    docs_root = ROOT / "docs"
    assert not (ROOT / "documentation").exists(), "Legacy documentation/ directory should be merged into docs/"
    expected_docs = [
        docs_root / "architecture" / "backend.md",
        docs_root / "architecture" / "frontend.md",
        docs_root / "architecture" / "desktop.md",
        docs_root / "architecture" / "session_cache.md",
        docs_root / "architecture" / "migration_pipeline.md",
        docs_root / "development" / "README.md",
        docs_root / "deployment" / "README.md",
        docs_root / "testing" / "README.md",
        docs_root / "references" / "semantic" / "address_semantics.md",
        docs_root / "references" / "vendor" / "FortiGate Selected CLI References.md",
    ]
    missing_docs = [str(p.relative_to(ROOT)) for p in expected_docs if not p.is_file()]
    assert not missing_docs, f"Missing organized docs: {missing_docs}"
