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
    from ...source_reporting import options
    import fwmigrate.conversion.builtin
"""
    found = imports_in_source(source, "fwmigrate.vendors.fortigate")
    assert "fwmigrate.conversion" in found
    assert "fwmigrate.conversion.registry" in found
    assert "fwmigrate.source_reporting.options" in found
    assert "fwmigrate.conversion.builtin" in found

    nested_pkg_found = imports_in_source("from ..web_api import source\n", "fwmigrate.analysis.objects")
    assert "fwmigrate.analysis.web_api.source" in nested_pkg_found
    root_crossing = imports_in_source("from ...web_api import source\n", "fwmigrate.analysis.objects")
    assert "fwmigrate.web_api.source" in root_crossing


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
        SRC_ROOT / "extraction" / "sanitize.py",
        SRC_ROOT / "extraction" / "_sanitize_native.cpp",
        SRC_ROOT / "source_reporting" / "ip_match.py",
        SRC_ROOT / "source_reporting" / "_ip_native.cpp",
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
        "fwmigrate.extraction.sanitize",
        "fwmigrate.extraction._sanitize_native",
        "fwmigrate.source_reporting.ip_match",
        "fwmigrate.source_reporting._ip_native",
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

    assert not list((SRC_ROOT / "extraction").glob("_sanitize_native*"))
    assert (SRC_ROOT / "sanitization" / "_sanitize_native.cpp").is_file()
    assert not list((SRC_ROOT / "source_reporting").glob("_ip_native*"))
    assert (SRC_ROOT / "analysis" / "objects" / "_ip_native.cpp").is_file()
    retired_literals = (
        "fwmigrate.extraction." + "_sanitize_native",
        "fwmigrate.source_reporting." + "_ip_native",
    )
    literal_offenders = [
        f"{path.relative_to(REPO_ROOT)}:{literal}"
        for root_dir in (SRC_ROOT, TESTS_ROOT, REPO_ROOT / "scripts")
        for path in sorted(root_dir.rglob("*.py"))
        if path.resolve() != Path(__file__).resolve()
        for literal in retired_literals
        if literal in path.read_text(encoding="utf-8", errors="ignore")
    ]
    assert not literal_offenders, f"Retired native module references found: {literal_offenders}"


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


def test_production_native_extensions_use_centralized_loader():
    from scripts.build.build_native_exts import native_extension_modules

    native_modules = native_extension_modules()
    native_runtime_dir = (SRC_ROOT / "native_runtime").resolve()
    direct_import_violations: list[tuple[str, list[str]]] = []
    for path in sorted(SRC_ROOT.rglob("*.py")):
        if native_runtime_dir in path.resolve().parents:
            continue
        imports = iter_imported_modules(path)
        bad = sorted(mod for mod in imports if any(within_package(mod, native_mod) for native_mod in native_modules))
        if bad:
            direct_import_violations.append((str(path.relative_to(REPO_ROOT)), bad))
    assert not direct_import_violations, f"Direct native extension imports bypass native_runtime: {direct_import_violations}"

    centralized_targets = (
        SRC_ROOT / "sanitization" / "config_anonymizer.py",
        SRC_ROOT / "conversion" / "cisco_asa_to_fortigate" / "semantics" / "address_space.py",
        SRC_ROOT / "conversion" / "cisco_asa_to_palo_alto" / "semantics" / "address_space.py",
    )
    for target in centralized_targets:
        assert "fwmigrate.native_runtime.load_extension" in iter_imported_modules(target), (
            f"{target.relative_to(REPO_ROOT)} must import load_extension from fwmigrate.native_runtime"
        )
        tree = parse_python_ast(target)
        for node in ast.walk(tree):
            if isinstance(node, ast.Try):
                for handler in node.handlers:
                    htype = ast.unparse(handler.type) if handler.type else ""
                    assert "ImportError" not in htype and "ModuleNotFoundError" not in htype, (
                        f"{target.relative_to(REPO_ROOT)} must not catch ImportError for native loading"
                    )

    valid_native_modules = set(native_modules)
    unknown_native_loads: list[tuple[str, str]] = []
    for path in sorted(SRC_ROOT.rglob("*.py")):
        for node in ast.walk(parse_python_ast(path)):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "load_extension"
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
            ):
                if node.args[0].value not in valid_native_modules:
                    unknown_native_loads.append((str(path.relative_to(REPO_ROOT)), node.args[0].value))
    assert not unknown_native_loads, f"Non-canonical load_extension() targets found: {unknown_native_loads}"


def test_lower_layers_and_native_runtime_respect_boundaries():
    native_runtime_violations: list[tuple[str, list[str]]] = []
    for path in sorted((SRC_ROOT / "native_runtime").rglob("*.py")):
        bad = sorted(
            mod
            for mod in iter_imported_modules(path)
            if within_package(mod, "fwmigrate") and not within_package(mod, "fwmigrate.native_runtime")
        )
        if bad:
            native_runtime_violations.append((str(path.relative_to(SRC_ROOT)), bad))
    assert not native_runtime_violations, native_runtime_violations

    infra_tsf_forbidden = (
        "flask",
        "werkzeug",
        "click",
        "fwmigrate.web",
        "fwmigrate.web_api",
        "fwmigrate.web_support",
        "fwmigrate.main",
        "fwmigrate.conversion",
    )
    violations: list[tuple[str, list[str]]] = []
    for layer in ("infrastructure", "tsf"):
        violations.extend(_check_layer_imports(SRC_ROOT / layer, infra_tsf_forbidden))
    for layer in ("collection", "extraction"):
        violations.extend(_check_layer_imports(SRC_ROOT / layer, ("flask", "werkzeug", "click")))
    assert not violations, violations


def test_backend_python_directories_have_package_markers():
    import subprocess
    import sys

    resource_only_dirs = {
        (SRC_ROOT / "analysis" / "maintenance" / "lifecycle_data").resolve(),
    }
    ignored_dir_names = {"__pycache__"}

    missing_markers: list[str] = []
    unexpected_markers: list[str] = []
    for directory in sorted([SRC_ROOT, *(p for p in SRC_ROOT.rglob("*") if p.is_dir())]):
        if any(part in ignored_dir_names or part.endswith(".egg-info") for part in directory.parts):
            continue
        resolved = directory.resolve()
        has_init = (directory / "__init__.py").is_file()
        if resolved in resource_only_dirs:
            if has_init:
                unexpected_markers.append(str(directory.relative_to(REPO_ROOT)))
            continue
        contains_py = any(directory.rglob("*.py"))
        if contains_py and not has_init:
            missing_markers.append(str(directory.relative_to(REPO_ROOT)))

    assert not missing_markers, f"Backend Python directories missing __init__.py: {missing_markers}"
    assert not unexpected_markers, f"Resource-only directories must not define __init__.py: {unexpected_markers}"

    # Root package marker must stay side-effect-free and resolve fwmigrate.__file__.
    tree = parse_python_ast(SRC_ROOT / "__init__.py")
    top_level_nodes = [
        node
        for node in tree.body
        if not (
            isinstance(node, ast.Expr)
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        )
    ]
    assert not top_level_nodes, "src/fwmigrate/__init__.py must remain docstring-only without eager imports"

    probe = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys; import fwmigrate; "
                "assert fwmigrate.__file__ and fwmigrate.__file__.endswith('__init__.py'); "
                "eager = [m for m in ('fwmigrate.web', 'fwmigrate.main', 'fwmigrate.vendors', "
                "'fwmigrate.conversion', 'fwmigrate.analysis') if m in sys.modules]; "
                "assert not eager, eager"
            ),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert probe.returncode == 0, f"Root package probe failed: {probe.stderr or probe.stdout}"


def test_script_packages_have_markers_and_standardized_imports():
    scripts_root = REPO_ROOT / "scripts"
    expected_packages = (
        scripts_root,
        scripts_root / "acceptance",
        scripts_root / "audits",
        scripts_root / "benchmarks",
        scripts_root / "browser",
        scripts_root / "build",
        scripts_root / "desktop_runtime",
        scripts_root / "release",
    )
    missing_inits = [
        str(pkg.relative_to(REPO_ROOT))
        for pkg in expected_packages
        if not (pkg / "__init__.py").is_file()
    ]
    assert not missing_inits, f"Script packages missing __init__.py: {missing_inits}"

    for marker in (scripts_root / "__init__.py", scripts_root / "browser" / "__init__.py"):
        tree = parse_python_ast(marker)
        non_doc_nodes = [
            node
            for node in tree.body
            if not (
                isinstance(node, ast.Expr)
                and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, str)
            )
        ]
        assert not non_doc_nodes, f"{marker.relative_to(REPO_ROOT)} must stay docstring-only"

    # PyInstaller frozen desktop entry points retain direct-bundle fallback imports.
    for entry_name in ("desktop_launcher.py", "desktop_server.py"):
        entry_source = (scripts_root / entry_name).read_text(encoding="utf-8")
        assert "from desktop_runtime import" in entry_source
        assert "from scripts.desktop_runtime import" in entry_source

    # Non-desktop scripts must not use relative or flat sibling fallback imports across script packages.
    for py_path in sorted(scripts_root.rglob("*.py")):
        rel = py_path.relative_to(scripts_root).as_posix()
        if rel in {"desktop_launcher.py", "desktop_server.py"} or rel.startswith("desktop_runtime/"):
            continue
        tree = parse_python_ast(py_path)
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.level > 0:
                raise AssertionError(f"Unexpected relative import in {py_path.relative_to(REPO_ROOT)}")
            if isinstance(node, ast.ImportFrom) and node.module in {
                "desktop_runtime",
                "startup_trace",
                "benchmark_fortigate_fast_excel",
            }:
                raise AssertionError(f"Unexpected flat sibling import {node.module} in {py_path.relative_to(REPO_ROOT)}")
