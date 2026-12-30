"""Tests for Nuitka module staging, AST hidden-import collection, and packaging paths."""

from __future__ import annotations

from pathlib import Path

import pytest

pytestmark = pytest.mark.packaging

from scripts.build import build_native_exts, build_nuitka_modules


def test_target_modules_all_exist_as_single_files():
    src_root = build_nuitka_modules.ROOT / "src"
    targets = build_nuitka_modules.TARGET_MODULES
    assert len(targets) == len(set(targets))
    assert not set(targets) & set(build_nuitka_modules.NATIVE_EXTENSIONS)
    for mod in targets:
        target = src_root.joinpath(*mod.split(".")).with_suffix(".py")
        assert target.is_file(), f"Missing target module source: {target}"


def test_extract_hidden_imports_resolves_absolute_and_relative(tmp_path: Path):
    src = tmp_path / "sample.py"
    src.write_text(
        "from __future__ import annotations\n"
        "import json\n"
        "from collections import Counter\n"
        "from . import _fortigate_native\n"
        "from ..nodes import FortiGateConfigTree\n"
        "from fwmigrate.source_reporting import metrics\n",
        encoding="utf-8",
    )
    imports = build_nuitka_modules.extract_hidden_imports(
        "fwmigrate.vendors.fortigate.extraction.sample",
        src,
    )
    assert "__future__" not in imports
    assert "json" in imports
    assert "collections" in imports
    assert "collections.Counter" not in imports
    assert "fwmigrate.vendors.fortigate.extraction._fortigate_native" in imports
    assert "fwmigrate.vendors.fortigate.nodes" in imports
    assert "fwmigrate.source_reporting" in imports
    assert "fwmigrate.source_reporting.metrics" in imports


def test_stage_workspace_replaces_only_compiled_modules_and_writes_hidden_imports(tmp_path: Path):
    src_pkg = tmp_path / "src/fwmigrate"
    sub_pkg = src_pkg / "subpkg"
    sub_pkg.mkdir(parents=True)
    (src_pkg / "__init__.py").write_text("", encoding="utf-8")
    compiled_src = sub_pkg / "hot.py"
    compiled_src.write_text("import decimal\n", encoding="utf-8")
    sibling_src = sub_pkg / "keep.py"
    sibling_src.write_text("x = 1\n", encoding="utf-8")
    native_pyd = sub_pkg / "_native.cp314-win_amd64.pyd"
    native_pyd.write_bytes(b"MZ-native")

    fake_pyd = tmp_path / "cache/hot.cp314-win_amd64.pyd"
    fake_pyd.parent.mkdir(parents=True)
    fake_pyd.write_bytes(b"MZ-fake-pyd")

    staged_src = tmp_path / "installer/build/staged_src"
    staged_deps = tmp_path / "installer/build/staged_deps"
    hidden_file = tmp_path / "installer/build/nuitka_hidden_imports.txt"

    build_nuitka_modules.stage_workspace(
        src_package_dir=src_pkg,
        staged_src=staged_src,
        staged_deps=staged_deps,
        hidden_imports_file=hidden_file,
        compiled_first_party={"fwmigrate.subpkg.hot": (compiled_src, fake_pyd)},
        compiled_third_party={},
    )

    assert not (staged_src / "fwmigrate/subpkg/hot.py").exists()
    assert (staged_src / "fwmigrate/subpkg/hot.cp314-win_amd64.pyd").is_file()
    assert (staged_src / "fwmigrate/subpkg/keep.py").is_file()
    assert (staged_src / "fwmigrate/subpkg/_native.cp314-win_amd64.pyd").is_file()
    assert compiled_src.is_file()  # Original src/ must never be mutated.
    assert not staged_deps.exists()
    assert hidden_file.read_text(encoding="utf-8").splitlines() == ["decimal"]


def test_verify_frozen_backend_checks_pyd_presence(tmp_path: Path):
    backend = tmp_path / "backend"
    internal = backend / "_internal"
    mod_dir = internal / "fwmigrate/subpkg"
    mod_dir.mkdir(parents=True)
    (mod_dir / "hot.cp314-win_amd64.pyd").write_bytes(b"pyd")

    build_nuitka_modules.verify_frozen_backend(
        backend,
        expected_modules=("fwmigrate.subpkg.hot",),
        nuitka_modules=("fwmigrate.subpkg.hot",),
    )

    with pytest.raises(RuntimeError, match="Missing compiled .pyd files"):
        build_nuitka_modules.verify_frozen_backend(
            backend,
            expected_modules=("fwmigrate.subpkg.hot", "fwmigrate.subpkg.missing"),
            nuitka_modules=("fwmigrate.subpkg.hot",),
        )


def test_nuitka_cache_uses_fingerprint_instead_of_source_timestamps(tmp_path: Path):
    source = tmp_path / "hot.py"
    source.write_text("value = 1\n", encoding="utf-8")
    compiled = tmp_path / "hot.pyd"
    compiled.write_bytes(b"compiled")
    fingerprint = "a" * 64
    assert build_nuitka_modules.needs_rebuild(source, compiled, fingerprint=fingerprint)
    marker = compiled.with_suffix(compiled.suffix + ".fingerprint")
    marker.write_text(fingerprint, encoding="ascii")
    assert not build_nuitka_modules.needs_rebuild(source, compiled, fingerprint=fingerprint)
    assert build_nuitka_modules.needs_rebuild(source, compiled, fingerprint="b" * 64)
    assert build_nuitka_modules.needs_rebuild(source, compiled, fingerprint=fingerprint, force=True)


def test_installer_paths_are_unified_across_packaging_configs():
    root = build_nuitka_modules.ROOT
    assert build_native_exts.DEFAULT_OBJ_ROOT == root / "installer/build/native_exts"
    iss_text = (root / "scripts/installer/FirewallMigrationTool.iss").read_text(encoding="utf-8")
    assert r"..\..\installer\dist\FirewallMigrationTool" in iss_text
    assert r"..\..\installer" in iss_text
    publisher = (root / "scripts/release/publish_local.ps1").read_text(encoding="utf-8")
    assert "FirewallMigrationTool-Setup-$version.exe" in publisher
    assert "SHA256SUMS.txt" in publisher
    assert "SHA256SUMS.txt.sig" in publisher
    assert "UPDATE_MANIFEST_PRIVATE_KEY_PEM" in publisher
    assert "sign_release_manifest.py" in publisher
    assert "generate_checksums.py" in publisher
    assert "validate_release.py" in publisher


def test_nuitka_native_extensions_reuse_authoritative_manifest():
    expected = build_native_exts.native_extension_modules()
    assert len(expected) == len(set(expected)) == 8
    assert build_nuitka_modules.NATIVE_EXTENSIONS == expected
    assert "fwmigrate.analysis.objects._reference_graph_native" in build_nuitka_modules.NATIVE_EXTENSIONS


@pytest.mark.parametrize(
    "ext_suffix",
    [".cp314-win_amd64.pyd", ".cpython-314-x86_64-linux-gnu.so"],
    ids=["windows-pyd", "linux-so"],
)
def test_frozen_backend_staging_and_verification_cover_all_seven_extensions(tmp_path: Path, ext_suffix: str):
    import shutil

    src_pkg = tmp_path / "src/fwmigrate"
    (src_pkg / "__init__.py").parent.mkdir(parents=True)
    (src_pkg / "__init__.py").write_text("", encoding="utf-8")

    for mod in build_native_exts.native_extension_modules():
        rel_parts = mod.split(".")[1:]
        ext_path = src_pkg.joinpath(*rel_parts).with_name(f"{rel_parts[-1]}{ext_suffix}")
        ext_path.parent.mkdir(parents=True, exist_ok=True)
        ext_path.write_bytes(b"native-binary")

    staged_src = tmp_path / "staged_src"
    staged_deps = tmp_path / "staged_deps"
    hidden_file = tmp_path / "hidden_imports.txt"
    build_nuitka_modules.stage_workspace(
        src_package_dir=src_pkg,
        staged_src=staged_src,
        staged_deps=staged_deps,
        hidden_imports_file=hidden_file,
        compiled_first_party={},
        compiled_third_party={},
    )

    backend = tmp_path / "backend"
    shutil.copytree(staged_src / "fwmigrate", backend / "_internal/fwmigrate")
    build_nuitka_modules.verify_frozen_backend(
        backend,
        expected_modules=build_nuitka_modules.NATIVE_EXTENSIONS,
        nuitka_modules=(),
    )

    ref_graph_bin = backend / f"_internal/fwmigrate/analysis/objects/_reference_graph_native{ext_suffix}"
    ref_graph_bin.unlink()
    with pytest.raises(RuntimeError, match="_reference_graph_native"):
        build_nuitka_modules.verify_frozen_backend(
            backend,
            expected_modules=build_nuitka_modules.NATIVE_EXTENSIONS,
            nuitka_modules=(),
        )


@pytest.mark.parametrize("prefix", [
    "fwmigrate.vendors.fortigate.",
    "fwmigrate.vendors.palo_alto.",
    "fwmigrate.vendors.juniper_srx.",
    "fwmigrate.vendors.cisco_ftd.",
    "fwmigrate.vendors.cisco_asa.",
    "fwmigrate.vendors.checkpoint.",
    "fwmigrate.source_reporting.",
    "fwmigrate.analysis.objects.",
    "fwmigrate.conversion.",
])
def test_nuitka_targets_cover_vendor_and_shared_computation(prefix):
    assert any(module.startswith(prefix) for module in build_nuitka_modules.TARGET_MODULES)


def test_nuitka_fingerprint_supports_external_source_and_lto(tmp_path, monkeypatch):
    monkeypatch.setattr(build_nuitka_modules, "_compiler_identity", lambda: "test-compiler")
    source = tmp_path / "external_module.py"
    source.write_text("value = 1\n", encoding="utf-8")
    fingerprint = build_nuitka_modules.module_fingerprint
    baseline = fingerprint("example.external_module", source)
    assert baseline == fingerprint("example.external_module", source, lto="no")
    assert baseline != fingerprint("example.external_module", source, lto="yes")
    source.write_text("value = 2\n", encoding="utf-8")
    assert baseline != fingerprint("example.external_module", source)


def test_third_party_targets_reject_standalone_modules():
    with pytest.raises(ValueError, match="package submodule"):
        build_nuitka_modules._third_party_package_dir("standalone")


def test_stage_workspace_replaces_selected_third_party_submodule(tmp_path, monkeypatch):
    from types import SimpleNamespace

    src_pkg = tmp_path / "src/fwmigrate"
    src_pkg.mkdir(parents=True)
    (src_pkg / "__init__.py").write_text("", encoding="utf-8")
    pkg_dir = tmp_path / "external/demo_package"
    pkg_dir.mkdir(parents=True)
    (pkg_dir / "__init__.py").write_text("", encoding="utf-8")
    source = pkg_dir / "hot.py"
    source.write_text("value = 1\n", encoding="utf-8")
    (pkg_dir / "other.py").write_text("value = 2\n", encoding="utf-8")
    compiled = tmp_path / "hot.cp314-win_amd64.pyd"
    compiled.write_bytes(b"test-pyd")
    monkeypatch.setattr(
        build_nuitka_modules.importlib.util, "find_spec",
        lambda name: SimpleNamespace(submodule_search_locations=[str(pkg_dir)]),
    )
    staged_deps = tmp_path / "build/staged_deps"
    build_nuitka_modules.stage_workspace(
        src_package_dir=src_pkg,
        staged_src=tmp_path / "build/staged_src",
        staged_deps=staged_deps,
        hidden_imports_file=tmp_path / "build/hidden.txt",
        compiled_first_party={},
        compiled_third_party={"demo_package.hot": (source, compiled)},
    )
    assert source.is_file()
    assert not (staged_deps / "demo_package/hot.py").exists()
    assert (staged_deps / "demo_package" / compiled.name).is_file()
    assert (staged_deps / "demo_package/other.py").is_file()


def test_module_fingerprint_ignores_project_version(tmp_path, monkeypatch):
    monkeypatch.setattr(build_nuitka_modules, "ROOT", tmp_path)
    monkeypatch.setattr(build_nuitka_modules, "_compiler_identity", lambda: "compiler")
    project = tmp_path / "pyproject.toml"
    source = tmp_path / "hot.py"
    project.write_text('[project]\nversion = "1.0"\n', encoding="utf-8")
    source.write_text("x = 1\n", encoding="utf-8")
    before = build_nuitka_modules.module_fingerprint("sample.hot", source)
    project.write_text('[project]\nversion = "2.0"\n', encoding="utf-8")
    assert before == build_nuitka_modules.module_fingerprint("sample.hot", source)
    monkeypatch.setattr(build_nuitka_modules, "_compiler_identity", lambda: "other-compiler")
    assert before != build_nuitka_modules.module_fingerprint("sample.hot", source)


def test_parallel_modules_share_budget_and_preserve_order(tmp_path, monkeypatch):
    from threading import Barrier, Lock
    barrier = Barrier(2, timeout=5)
    lock = Lock()
    calls = []
    def fake_compile(name, source, cache_dir, *, jobs, force, lto):
        with lock:
            calls.append((name, jobs))
        barrier.wait()
        return cache_dir / (name + ".pyd")
    monkeypatch.setattr(build_nuitka_modules, "_compiler_identity", lambda: "compiler")
    monkeypatch.setattr(build_nuitka_modules, "compile_nuitka_module", fake_compile)
    sources = {name: tmp_path / (name + ".py") for name in ("a", "b")}
    results = build_nuitka_modules.compile_modules(sources, tmp_path, jobs=6, workers=2)
    assert list(results) == ["a", "b"]
    assert sorted(calls) == [("a", 3), ("b", 3)]


def test_sync_preserves_unchanged_files_and_removes_deleted_files(tmp_path):
    import os
    source = tmp_path / "source.py"
    source.write_text("x = 1", encoding="utf-8")
    dest = tmp_path / "staged"
    desired = {Path("module.py"): source}
    build_nuitka_modules._sync_files(dest, desired)
    target = dest / "module.py"
    os.utime(target, (100, 100))
    (dest / "obsolete.py").write_text("old", encoding="utf-8")
    build_nuitka_modules._sync_files(dest, desired)
    assert target.stat().st_mtime == 100
    assert not (dest / "obsolete.py").exists()
    source.write_text("x = 2", encoding="utf-8")
    build_nuitka_modules._sync_files(dest, desired)
    assert target.read_text(encoding="utf-8") == "x = 2"
    assert target.stat().st_mtime > 100


def test_incremental_packaging_reuses_verified_output_and_invalidates(tmp_path, monkeypatch):
    from types import SimpleNamespace
    backend = tmp_path / "pyinstaller_dist/fwmigrate-server"
    executable = backend / "fwmigrate-server.exe"
    keys = ["env-a", "input-a"]
    calls = []
    def fake_run(command, **kwargs):
        calls.append(list(command))
        backend.mkdir(parents=True, exist_ok=True)
        executable.write_bytes(b"new executable")
        return SimpleNamespace(returncode=0)
    monkeypatch.setattr(build_nuitka_modules, "_packaging_inputs", lambda *_: tuple(keys))
    monkeypatch.setattr(build_nuitka_modules, "verify_frozen_backend", lambda *_: None)
    monkeypatch.setattr(build_nuitka_modules.subprocess, "run", fake_run)
    def run(args=None):
        return build_nuitka_modules._run_incremental_packaging(
            tmp_path, args or [], ["python", "-m", "PyInstaller", *(args or [])], {})
    assert run() == 0
    assert "--clean" in calls[-1]
    assert run() == 0
    assert len(calls) == 1
    keys[1] = "input-b"
    assert run() == 0
    assert "--clean" not in calls[-1]
    keys[0] = "env-b"
    keys[1] = "input-c"
    assert run() == 0
    assert "--clean" in calls[-1]
    executable.write_bytes(b"corrupted")
    assert run() == 0
    assert "--clean" in calls[-1]
    assert run(["--clean"]) == 0
    assert "--clean" in calls[-1]
    assert len(calls) == 5


def test_failed_packaging_invalidates_previous_state(tmp_path, monkeypatch):
    from types import SimpleNamespace
    backend = tmp_path / "pyinstaller_dist/fwmigrate-server"
    backend.mkdir(parents=True)
    (backend / "fwmigrate-server.exe").write_bytes(b"old")
    state = tmp_path / "pyinstaller.fingerprint.json"
    state.write_text('{"environment":"env","fingerprint":"old"}', encoding="utf-8")
    monkeypatch.setattr(build_nuitka_modules, "_packaging_inputs", lambda *_: ("env", "new"))
    monkeypatch.setattr(build_nuitka_modules.subprocess, "run", lambda *a, **kw: SimpleNamespace(returncode=1))
    assert build_nuitka_modules._run_incremental_packaging(tmp_path, [], ["python", "-m", "PyInstaller"], {}) == 1
    assert not state.exists()


def test_failed_nuitka_rebuild_removes_stale_binary_and_marker(tmp_path, monkeypatch):
    import subprocess
    source = tmp_path / "hot.py"
    source.write_text("x = 1", encoding="utf-8")
    module = "sample.hot"
    cache = tmp_path / "cache"
    output = cache / module / "hot.pyd"
    output.parent.mkdir(parents=True)
    output.write_bytes(b"stale")
    marker = output.with_suffix(".pyd.fingerprint")
    marker.write_text("old", encoding="ascii")
    monkeypatch.setattr(build_nuitka_modules, "_ext_suffix", lambda: ".pyd")
    monkeypatch.setattr(build_nuitka_modules, "module_fingerprint", lambda *a, **kw: "new")
    monkeypatch.setattr(build_nuitka_modules, "_check_nuitka_version", lambda: None)
    def fail(*args, **kwargs):
        raise subprocess.CalledProcessError(1, args[0])
    monkeypatch.setattr(build_nuitka_modules.subprocess, "run", fail)
    with pytest.raises(subprocess.CalledProcessError):
        build_nuitka_modules.compile_nuitka_module(module, source, cache, jobs=1)
    assert not output.exists()
    assert not marker.exists()
