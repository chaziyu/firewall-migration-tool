"""Architecture boundary tests for Phase 3 analysis, sanitization, and reporting separation."""

from __future__ import annotations

import ast
from importlib.util import resolve_name
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2] / "src" / "fwmigrate"


def _imports(path: Path) -> set[str]:
    package = ".".join(("fwmigrate", *path.parent.relative_to(ROOT).parts))
    tree = ast.parse(path.read_text(encoding="utf-8-sig"), filename=str(path))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                module = resolve_name("." * node.level + (node.module or ""), package)
            else:
                module = node.module or ""
            if module:
                found.add(module)
                for alias in node.names:
                    found.add(f"{module}.{alias.name}")
    return found


def _within(module: str, prefix: str) -> bool:
    return module == prefix or module.startswith(f"{prefix}.")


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
    violations: list[tuple[str, list[str]]] = []
    for path in sorted((ROOT / "analysis").rglob("*.py")):
        bad = sorted(mod for mod in _imports(path) if any(_within(mod, p) for p in forbidden))
        if bad:
            violations.append((str(path.relative_to(ROOT)), bad))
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
    violations: list[tuple[str, list[str]]] = []
    for path in sorted((ROOT / "sanitization").rglob("*.py")):
        bad = sorted(mod for mod in _imports(path) if any(_within(mod, p) for p in forbidden))
        if bad:
            violations.append((str(path.relative_to(ROOT)), bad))
    assert not violations, violations


def test_source_reporting_does_not_import_web_cli_or_conversion():
    forbidden = (
        "flask",
        "werkzeug",
        "click",
        "fwmigrate.conversion",
        "fwmigrate.web",
        "fwmigrate.web_api",
        "fwmigrate.web_support",
        "fwmigrate.main",
        "fwmigrate.ir",
    )
    violations: list[tuple[str, list[str]]] = []
    for path in sorted((ROOT / "source_reporting").rglob("*.py")):
        bad = sorted(mod for mod in _imports(path) if any(_within(mod, p) for p in forbidden))
        if bad:
            violations.append((str(path.relative_to(ROOT)), bad))
    assert not violations, violations


def test_pm_checklist_evaluation_is_decoupled_from_excel_generation():
    checklist_path = ROOT / "analysis" / "maintenance" / "checklist.py"
    pm_excel_path = ROOT / "source_reporting" / "pm_excel.py"
    assert checklist_path.is_file()
    assert pm_excel_path.is_file()
    checklist_imports = _imports(checklist_path)
    assert not any(_within(mod, "openpyxl") for mod in checklist_imports)
    assert not any(_within(mod, "fwmigrate.source_reporting") for mod in checklist_imports)


def test_obsolete_compatibility_shims_are_removed_and_never_imported():
    retired_paths = (
        ROOT / "source_reporting" / "policy_lookup.py",
        ROOT / "source_reporting" / "route_lookup.py",
        ROOT / "source_reporting" / "packet_trace.py",
        ROOT / "source_reporting" / "config_diff.py",
        ROOT / "source_reporting" / "juniper_config_diff.py",
        ROOT / "source_reporting" / "juniper_route_lookup.py",
        ROOT / "source_reporting" / "object_semantics.py",
        ROOT / "source_reporting" / "object_analysis",
        ROOT / "source_reporting" / "exposure.py",
        ROOT / "source_reporting" / "certificates.py",
        ROOT / "source_reporting" / "sanitizer.py",
        ROOT / "source_reporting" / "pm_checklist.py",
        ROOT / "web_support" / "analysis_cache.py",
    )
    existing = [str(p.relative_to(ROOT)) for p in retired_paths if p.exists()]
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
    for root_dir in (ROOT, ROOT.parents[1] / "tests"):
        for path in sorted(root_dir.rglob("*.py")):
            if root_dir == ROOT:
                imports = _imports(path)
            else:
                tree = ast.parse(path.read_text(encoding="utf-8-sig"), filename=str(path))
                imports = set()
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        imports.update(alias.name for alias in node.names)
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        imports.add(node.module)
            bad = sorted(mod for mod in imports if any(_within(mod, retired) for retired in retired_modules))
            if bad:
                violations.append((str(path.relative_to(ROOT.parents[1])), bad))
    assert not violations, f"Obsolete compatibility imports found: {violations}"
