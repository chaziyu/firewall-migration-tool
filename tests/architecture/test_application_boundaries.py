"""Architecture boundary tests for the transport-independent application layer."""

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


def test_application_layer_does_not_import_flask_werkzeug_click_or_web_routes():
    forbidden = (
        "flask",
        "werkzeug",
        "click",
        "webview",
        "fwmigrate.web",
        "fwmigrate.web_api",
        "fwmigrate.web_support",
        "fwmigrate.main",
    )
    violations: list[tuple[str, list[str]]] = []
    for path in sorted((ROOT / "application").rglob("*.py")):
        bad = sorted(mod for mod in _imports(path) if any(_within(mod, p) for p in forbidden))
        if bad:
            violations.append((str(path.relative_to(ROOT)), bad))
    assert not violations, violations


def test_application_layer_does_not_access_flask_request_or_current_app():
    forbidden_names = {"current_app", "has_app_context", "has_request_context"}
    violations: list[str] = []
    for path in sorted((ROOT / "application").rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8-sig"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and node.id in forbidden_names:
                violations.append(f"{path.relative_to(ROOT)} references {node.id}")
    assert not violations, violations


def test_core_processing_modules_do_not_import_web_or_cli():
    core_layers = ("vendors", "analysis", "sanitization", "source_reporting", "extraction", "collection", "conversion", "tsf")
    forbidden = ("flask", "werkzeug", "click", "fwmigrate.web", "fwmigrate.web_api", "fwmigrate.web_support", "fwmigrate.main")
    violations: list[tuple[str, list[str]]] = []
    for layer in core_layers:
        for path in sorted((ROOT / layer).rglob("*.py")):
            rel = str(path.relative_to(ROOT))
            layer_forbidden = forbidden
            if layer == "conversion" and path.name == "cli.py" and path.parent.name == "application":
                layer_forbidden = tuple(item for item in forbidden if item != "click")
            bad = sorted(mod for mod in _imports(path) if any(_within(mod, p) for p in layer_forbidden))
            if bad:
                violations.append((rel, bad))
    assert not violations, violations


def test_migration_pairs_do_not_import_unrelated_pair_internals():
    pairs = sorted(path for path in (ROOT / "conversion").iterdir() if path.is_dir() and "_to_" in path.name)
    violations: list[tuple[str, list[str]]] = []
    for pair in pairs:
        other_pairs = [f"fwmigrate.conversion.{other.name}" for other in pairs if other != pair]
        for path in sorted(pair.rglob("*.py")):
            bad = sorted(mod for mod in _imports(path) if any(_within(mod, other) for other in other_pairs))
            if bad:
                violations.append((str(path.relative_to(ROOT)), bad))
    assert not violations, violations


def test_http_routes_delegate_to_application_services_instead_of_duplicating_orchestration():
    tsf_routes = ROOT / "web_api" / "tsf.py"
    tsf_bad = sorted(mod for mod in _imports(tsf_routes) if _within(mod, "fwmigrate.tsf"))
    assert not tsf_bad, f"web_api/tsf.py must delegate to application.tsf, not import fwmigrate.tsf: {tsf_bad}"

    migration_routes = ROOT / "web_api" / "migration.py"
    tree = ast.parse(migration_routes.read_text(encoding="utf-8-sig"), filename=str(migration_routes))
    forbidden_attrs = {
        "run_migration_pipeline",
        "run_automation_until_stable",
        "build_deterministic_draft",
        "approve_draft",
        "validate_approved_plan",
        "deployment_serial",
    }
    found_attrs = sorted(
        {
            node.attr
            for node in ast.walk(tree)
            if isinstance(node, ast.Attribute) and node.attr in forbidden_attrs
        }
    )
    assert not found_attrs, f"web_api/migration.py must delegate orchestration to application.migration: {found_attrs}"
