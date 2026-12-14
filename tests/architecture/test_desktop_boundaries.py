"""Architecture boundary tests for desktop runtime and native launcher decomposition."""

from __future__ import annotations

from tests.support.architecture import (
    REPO_ROOT,
    SCRIPTS_ROOT,
    iter_imported_modules,
    within_package,
)


def test_desktop_server_and_runtime_do_not_import_legacy_gui():
    targets = [SCRIPTS_ROOT / "desktop_server.py", *sorted((SCRIPTS_ROOT / "desktop_runtime").glob("*.py"))]
    assert targets, "Expected scripts/desktop_runtime/*.py modules to exist"
    forbidden = ("desktop_launcher", "webview")
    violations: list[str] = []
    for path in targets:
        assert path.exists(), f"Missing desktop runtime file: {path}"
        base = "" if path.parent == SCRIPTS_ROOT else "desktop_runtime"
        root = SCRIPTS_ROOT if path.parent == SCRIPTS_ROOT else SCRIPTS_ROOT / "desktop_runtime"
        for mod in iter_imported_modules(path, root=root, base_package=base, include_aliases=False):
            if any(within_package(mod, name) for name in forbidden):
                violations.append(f"{path.relative_to(REPO_ROOT)} imports {mod}")
    assert not violations, f"Desktop runtime must stay decoupled from legacy GUI: {violations}"


def test_decomposed_native_launcher_directories_exist():
    native_root = SCRIPTS_ROOT / "native_launcher"
    expected = (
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
    )
    missing = [str(p.relative_to(REPO_ROOT)) for p in expected if not p.exists()]
    assert not missing, f"Missing native launcher decomposed paths: {missing}"
