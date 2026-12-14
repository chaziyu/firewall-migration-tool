"""Architecture dependency and layer isolation boundary tests."""

from __future__ import annotations

import ast
from pathlib import Path

from tests.support.architecture import (
    REPO_ROOT,
    SRC_PARENT,
    SRC_ROOT,
    TESTS_ROOT,
    imports_in_source,
    iter_imported_modules,
    parse_python_ast,
    within_package,
)


def _check_layer_imports(layer_dir: Path, forbidden: tuple[str, ...]) -> list[tuple[str, list[str]]]:
    violations: list[tuple[str, list[str]]] = []
    for path in sorted(layer_dir.rglob("*.py")):
        bad = sorted(mod for mod in iter_imported_modules(path) if any(within_package(mod, p) for p in forbidden))
        if bad:
            violations.append((str(path.relative_to(SRC_ROOT)), bad))
    return violations


def test_import_scan_resolves_relative_and_function_local_imports():
    source = """
from ... import conversion
def deferred():
    from ...conversion import registry
    import fwmigrate.conversion.builtin
"""
    found = imports_in_source(source, "fwmigrate.vendors.fortigate")
    assert "fwmigrate.conversion" in found
    assert "fwmigrate.conversion.registry" in found
    assert "fwmigrate.conversion.builtin" in found


def test_vendor_source_and_reporting_layers_do_not_import_conversion():
    violations = []
    for layer in ("vendors", "source_reporting", "extraction"):
        violations.extend(_check_layer_imports(SRC_ROOT / layer, ("fwmigrate.conversion",)))
    assert not violations, violations


def test_directional_pair_implementations_do_not_import_other_pairs():
    pairs = sorted(path for path in (SRC_ROOT / "conversion").iterdir() if path.is_dir() and "_to_" in path.name)
    violations = []
    for pair in pairs:
        other_pairs = tuple(f"fwmigrate.conversion.{other.name}" for other in pairs if other != pair)
        for path in pair.rglob("*.py"):
            bad = sorted(
                mod
                for mod in iter_imported_modules(path)
                if any(within_package(mod, other) for other in other_pairs)
            )
            if bad:
                violations.append((str(path.relative_to(SRC_ROOT)), bad))
    assert not violations, violations


def test_analysis_layer_does_not_import_reporting_web_cli_or_conversion():
    forbidden = (
        "flask",
        "werkzeug",
        "click",
        "openpyxl",
        "fwmigrate.source_reporting",
        "fwmigrate.conversion",
        "fwmigrate.web",
        "fwmigrate.web_api",
        "fwmigrate.web_support",
        "fwmigrate.main",
        "fwmigrate.ir",
    )
    violations = _check_layer_imports(SRC_ROOT / "analysis", forbidden)
    assert not violations, violations


def test_sanitization_layer_does_not_import_reporting_web_cli_or_conversion():
    forbidden = (
        "flask",
        "werkzeug",
        "click",
        "openpyxl",
        "fwmigrate.source_reporting",
        "fwmigrate.conversion",
        "fwmigrate.web",
        "fwmigrate.web_api",
        "fwmigrate.web_support",
        "fwmigrate.main",
        "fwmigrate.ir",
    )
    violations = _check_layer_imports(SRC_ROOT / "sanitization", forbidden)
    assert not violations, violations


def test_obsolete_compatibility_shims_are_removed_and_never_imported():
    retired_paths = (
        SRC_ROOT / "source_reporting" / "policy_lookup.py",
        SRC_ROOT / "source_reporting" / "route_lookup.py",
        SRC_ROOT / "source_reporting" / "packet_trace.py",
        SRC_ROOT / "source_reporting" / "config_diff.py",
        SRC_ROOT / "source_reporting" / "juniper_config_diff.py",
        SRC_ROOT / "source_reporting" / "juniper_route_lookup.py",
        SRC_ROOT / "source_reporting" / "object_semantics.py",
        SRC_ROOT / "source_reporting" / "object_analysis",
        SRC_ROOT / "source_reporting" / "exposure.py",
        SRC_ROOT / "source_reporting" / "certificates.py",
        SRC_ROOT / "source_reporting" / "sanitizer.py",
        SRC_ROOT / "source_reporting" / "pm_checklist.py",
        SRC_ROOT / "web_support" / "analysis_cache.py",
    )
    existing = [str(p.relative_to(SRC_ROOT)) for p in retired_paths if p.exists()]
    assert not existing, f"Retired compatibility shims still exist: {existing}"

    retired_modules = (
        "fwmigrate.source_reporting.policy_lookup",
        "fwmigrate.source_reporting.route_lookup",
        "fwmigrate.source_reporting.packet_trace",
        "fwmigrate.source_reporting.config_diff",
        "fwmigrate.source_reporting.juniper_config_diff",
        "fwmigrate.source_reporting.juniper_route_lookup",
        "fwmigrate.source_reporting.object_semantics",
        "fwmigrate.source_reporting.object_analysis",
        "fwmigrate.source_reporting.exposure",
        "fwmigrate.source_reporting.certificates",
        "fwmigrate.source_reporting.sanitizer",
        "fwmigrate.source_reporting.pm_checklist",
        "fwmigrate.web_support.analysis_cache",
    )
    violations: list[tuple[str, list[str]]] = []
    for root_dir in (SRC_ROOT, TESTS_ROOT):
        for path in sorted(root_dir.rglob("*.py")):
            if root_dir == SRC_ROOT:
                imports = iter_imported_modules(path)
            else:
                imports = iter_imported_modules(path, root=TESTS_ROOT, base_package="tests", include_aliases=False)
            bad = sorted(mod for mod in imports if any(within_package(mod, retired) for retired in retired_modules))
            if bad:
                violations.append((str(path.relative_to(REPO_ROOT)), bad))
    assert not violations, f"Obsolete compatibility imports found: {violations}"


def test_decomposed_backend_packages_exist_and_respect_layer_boundaries():
    packages = (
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
    )
    forbidden_prefixes = ("fwmigrate.conversion", "fwmigrate.web_api", "fwmigrate.web_support")
    violations: list[str] = []
    for rel_pkg in packages:
        pkg_dir = SRC_PARENT / rel_pkg
        assert (pkg_dir / "__init__.py").is_file(), f"Missing decomposed package __init__.py: {rel_pkg}"
        py_files = sorted(pkg_dir.glob("*.py"))
        assert len(py_files) >= 2, f"Expected decomposed modules in {rel_pkg}"
        for path in py_files:
            for mod in iter_imported_modules(path, include_aliases=False):
                if any(within_package(mod, prefix) for prefix in forbidden_prefixes):
                    violations.append(f"{path.relative_to(REPO_ROOT)} imports {mod}")
    assert not violations, f"Disallowed cross-layer imports in decomposed packages: {violations}"


def test_decomposed_module_owners_and_layout_are_preserved():
    expected = (
        SRC_ROOT / "vendors" / "fortigate" / "web_report" / "builder.py",
        SRC_ROOT / "analysis" / "maintenance" / "contracts.py",
        SRC_ROOT / "analysis" / "maintenance" / "shared.py",
        SRC_ROOT / "vendors" / "fortigate" / "maintenance.py",
        SRC_ROOT / "vendors" / "palo_alto" / "maintenance.py",
        SRC_ROOT / "analysis" / "traffic" / "policy_shared.py",
        SRC_ROOT / "vendors" / "fortigate" / "policy_lookup.py",
        SRC_ROOT / "vendors" / "palo_alto" / "policy_lookup.py",
        SRC_ROOT / "vendors" / "cisco_asa" / "policy_lookup.py",
        SRC_ROOT / "vendors" / "cisco_asa" / "parser_handlers" / "services.py",
        SRC_ROOT / "vendors" / "cisco_asa" / "parser_handlers" / "acl.py",
        SRC_ROOT / "collection" / "checkpoint" / "acquisition.py",
        SRC_ROOT / "collection" / "checkpoint" / "planning.py",
        SRC_ROOT / "vendors" / "fortigate" / "export" / "excel_rows" / "interfaces.py",
        SRC_ROOT / "vendors" / "fortigate" / "export" / "excel_rows" / "routing.py",
        SRC_ROOT / "vendors" / "fortigate" / "export" / "excel_rows" / "topology.py",
        SRC_ROOT / "vendors" / "cisco_ftd" / "derived" / "objects.py",
        SRC_ROOT / "vendors" / "cisco_ftd" / "derived" / "policies.py",
        SRC_ROOT / "vendors" / "cisco_ftd" / "derived" / "topology.py",
    )
    missing = [str(p.relative_to(REPO_ROOT)) for p in expected if not p.exists()]
    assert not missing, f"Missing decomposed module owners: {missing}"

    assert not (SRC_ROOT / "web_support" / "artifact_signing.py").exists()
    offenders = [
        str(path.relative_to(REPO_ROOT))
        for path in (*SRC_PARENT.rglob("*.py"), *TESTS_ROOT.rglob("*.py"))
        if path.resolve() != Path(__file__).resolve()
        and "artifact_signing" in path.read_text(encoding="utf-8", errors="ignore")
        and any(isinstance(node, ast.AST) for node in (parse_python_ast(path),))
    ]
    assert not offenders, f"Found obsolete artifact_signing references: {offenders}"

    registry_facades = (
        SRC_ROOT / "vendors" / "fortigate" / "export" / "excel_rows",
        SRC_ROOT / "vendors" / "palo_alto" / "export" / "excel_rows",
        SRC_ROOT / "vendors" / "fortigate" / "extraction" / "selected_sections",
        SRC_ROOT / "vendors" / "palo_alto" / "extraction" / "extended",
    )
    for pkg in registry_facades:
        init_file = pkg / "__init__.py"
        reg_file = pkg / "registry.py"
        assert reg_file.is_file(), f"Missing registry module in {pkg.relative_to(REPO_ROOT)}"
        assert init_file.stat().st_size <= 2048, f"Oversized __init__.py facade: {init_file.relative_to(REPO_ROOT)}"

    scripts_root = REPO_ROOT / "scripts"
    expected_scripts = (
        scripts_root / "desktop_launcher.py",
        scripts_root / "desktop_server.py",
        scripts_root / "desktop_version.py",
        scripts_root / "build" / "build_native_exts.py",
        scripts_root / "build" / "build_nuitka_modules.py",
        scripts_root / "build" / "verify_native_runtime.py",
        scripts_root / "benchmarks" / "benchmark_excel_exports.py",
        scripts_root / "audits" / "audit_juniper_coverage.py",
        scripts_root / "release" / "sign_release_manifest.py",
        scripts_root / "acceptance" / "docker_image_smoke.py",
        scripts_root / "acceptance" / "run_native_manifest_acceptance.py",
        scripts_root / "acceptance" / "validate_desktop_acceptance_evidence.py",
    )
    missing_scripts = [str(p.relative_to(REPO_ROOT)) for p in expected_scripts if not p.is_file()]
    assert not missing_scripts, f"Missing organized scripts: {missing_scripts}"

    docs_root = REPO_ROOT / "docs"
    assert not (REPO_ROOT / "documentation").exists(), "Legacy documentation/ directory should be merged into docs/"
    expected_docs = (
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
    )
    missing_docs = [str(p.relative_to(REPO_ROOT)) for p in expected_docs if not p.is_file()]
    assert not missing_docs, f"Missing organized docs: {missing_docs}"
