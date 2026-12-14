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
