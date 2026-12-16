"""Architecture boundary tests for transport-independent application and web facades."""

from __future__ import annotations

import ast

from tests.support.architecture import (
    REPO_ROOT,
    SRC_ROOT,
    iter_imported_modules,
    parse_python_ast,
    within_package,
)


PAIR_PACKAGES = (
    "fwmigrate.conversion.checkpoint_to_fortigate",
    "fwmigrate.conversion.checkpoint_to_palo_alto",
    "fwmigrate.conversion.cisco_asa_to_cisco_ftd",
    "fwmigrate.conversion.cisco_asa_to_fortigate",
    "fwmigrate.conversion.cisco_asa_to_palo_alto",
    "fwmigrate.conversion.fortigate_to_palo_alto",
    "fwmigrate.conversion.palo_alto_to_fortigate",
    "fwmigrate.conversion.fortigate_to_juniper_srx",
    "fwmigrate.conversion.fortigate_to_cisco_asa",
    "fwmigrate.conversion.fortigate_to_checkpoint",
    "fwmigrate.conversion.palo_alto_to_juniper_srx",
    "fwmigrate.conversion.palo_alto_to_cisco_asa",
    "fwmigrate.conversion.palo_alto_to_checkpoint",
    "fwmigrate.conversion.palo_alto_to_cisco_ftd",
)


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
    for path in sorted((SRC_ROOT / "application").rglob("*.py")):
        bad = sorted(mod for mod in iter_imported_modules(path) if any(within_package(mod, p) for p in forbidden))
        if bad:
            violations.append((str(path.relative_to(SRC_ROOT)), bad))
    assert not violations, violations


def test_application_layer_does_not_access_flask_request_or_current_app():
    forbidden_names = {"current_app", "has_app_context", "has_request_context"}
    violations: list[str] = []
    for path in sorted((SRC_ROOT / "application").rglob("*.py")):
        tree = parse_python_ast(path)
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and node.id in forbidden_names:
                violations.append(f"{path.relative_to(SRC_ROOT)} references {node.id}")
    assert not violations, violations


def test_core_processing_modules_do_not_import_web_or_cli():
    core_layers = ("vendors", "analysis", "sanitization", "source_reporting", "extraction", "collection", "conversion", "tsf")
    forbidden = ("flask", "werkzeug", "click", "fwmigrate.web", "fwmigrate.web_api", "fwmigrate.web_support", "fwmigrate.main")
    violations: list[tuple[str, list[str]]] = []
    for layer in core_layers:
        for path in sorted((SRC_ROOT / layer).rglob("*.py")):
            layer_forbidden = forbidden
            if layer == "conversion" and path.name == "cli.py" and path.parent.name == "application":
                layer_forbidden = tuple(item for item in forbidden if item != "click")
            bad = sorted(mod for mod in iter_imported_modules(path) if any(within_package(mod, p) for p in layer_forbidden))
            if bad:
                violations.append((str(path.relative_to(SRC_ROOT)), bad))
    assert not violations, violations


def test_http_routes_delegate_to_application_services_instead_of_duplicating_orchestration():
    tsf_routes = SRC_ROOT / "web_api" / "tsf.py"
    tsf_bad = sorted(mod for mod in iter_imported_modules(tsf_routes) if within_package(mod, "fwmigrate.tsf"))
    assert not tsf_bad, f"web_api/tsf.py must delegate to application.tsf, not import fwmigrate.tsf: {tsf_bad}"

    migration_routes = SRC_ROOT / "web_api" / "migration.py"
    tree = parse_python_ast(migration_routes)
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


def test_web_uses_pair_application_facade_for_migration_semantics():
    web_paths = (
        SRC_ROOT / "web.py",
        *(SRC_ROOT / "web_api").glob("*.py"),
    )
    violations = {}
    for path in web_paths:
        pair_imports = {
            name
            for name in iter_imported_modules(path, include_aliases=False)
            if any(within_package(name, package) for package in PAIR_PACKAGES)
        }
        forbidden = pair_imports - {f"{package}.application" for package in PAIR_PACKAGES}
        if forbidden:
            violations[str(path.relative_to(REPO_ROOT))] = sorted(forbidden)

    assert not violations, violations


def test_web_composition_root_delegates_migration_routes():
    source = (SRC_ROOT / "web.py").read_text(encoding="utf-8")

    assert "register_migration_routes(" in source
    assert "register_palo_alto_to_fortigate_routes(" in source
    assert "register_fortigate_to_checkpoint_routes(" in source
    assert "migration_planner_registry=migration_planners" in source
    assert "object_reuse_classifier=classify_target_object_reuse" in source
    assert "@app.route('/api/migration/" not in source
    assert "@app.route('/api/deploy'" not in source
    assert "@app.route('/api/validate-candidate'" not in source
    assert "@app.route('/api/commit'" not in source
