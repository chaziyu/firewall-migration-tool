"""Minimal dependency guardrails for independent runtime layers."""

from tests.support.architecture import SRC_ROOT, iter_imported_modules, within_package


def _forbidden_imports(root, forbidden):
    return [
        (str(path.relative_to(SRC_ROOT)), module)
        for path in sorted(root.rglob("*.py"))
        for module in sorted(iter_imported_modules(path))
        if any(within_package(module, prefix) for prefix in forbidden)
    ]


def test_core_layer_isolation():
    transport = (
        "flask", "werkzeug", "fastapi", "starlette", "uvicorn", "click",
        "fwmigrate.web", "fwmigrate.web_asgi", "fwmigrate.web_api",
        "fwmigrate.web_support", "fwmigrate.main",
    )
    violations = []
    for layer in (
        "application", "vendors", "analysis", "sanitization", "source_reporting",
        "extraction", "collection", "conversion", "tsf", "infrastructure",
    ):
        violations.extend(_forbidden_imports(SRC_ROOT / layer, transport))
    for layer in ("vendors", "analysis", "sanitization", "source_reporting", "extraction"):
        violations.extend(_forbidden_imports(SRC_ROOT / layer, ("fwmigrate.conversion",)))
    for layer in ("analysis", "sanitization"):
        violations.extend(_forbidden_imports(SRC_ROOT / layer, ("fwmigrate.source_reporting", "openpyxl")))
    assert not violations, violations


def test_fortigate_semantic_layer_direction():
    root = SRC_ROOT / "vendors" / "fortigate"
    prefix = "fwmigrate.vendors.fortigate"
    presentation = ("reporting", "web_report", "export")
    forbidden = {
        "model": ("extraction", "relationships", "transform", "validation", *presentation),
        "relationships": ("transform", "validation", *presentation),
        "transform": ("validation", *presentation),
        "validation": presentation,
    }
    violations = []
    for layer, targets in forbidden.items():
        violations.extend(_forbidden_imports(root / layer, tuple(f"{prefix}.{name}" for name in targets)))
    assert not violations, violations


def test_conversion_pair_isolation():
    pairs = sorted(
        path for path in (SRC_ROOT / "conversion").iterdir()
        if path.is_dir() and "_to_" in path.name
    )
    violations = []
    for pair in pairs:
        forbidden = tuple(f"fwmigrate.conversion.{other.name}" for other in pairs if other != pair)
        violations.extend(_forbidden_imports(pair, forbidden))
    assert not violations, violations


def test_native_runtime_isolation():
    from scripts.build.build_native_exts import native_extension_modules

    native_runtime = SRC_ROOT / "native_runtime"
    native_modules = native_extension_modules()
    violations = []
    for path in sorted(SRC_ROOT.rglob("*.py")):
        for module in sorted(iter_imported_modules(path)):
            if native_runtime in path.parents:
                forbidden = within_package(module, "fwmigrate") and not within_package(
                    module, "fwmigrate.native_runtime",
                )
            else:
                forbidden = any(within_package(module, name) for name in native_modules)
            if forbidden:
                violations.append((str(path.relative_to(SRC_ROOT)), module))
    assert not violations, violations
