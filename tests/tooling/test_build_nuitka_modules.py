"""Tests for Nuitka module staging, AST hidden-import collection, and packaging paths."""

from __future__ import annotations

from pathlib import Path

import pytest

pytestmark = pytest.mark.packaging

from scripts.build import build_native_exts, build_nuitka_modules


def test_target_modules_all_exist_as_single_files():
    src_root = build_nuitka_modules.ROOT / "src"
    for mod in build_nuitka_modules.TARGET_MODULES:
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
    assert "Compression=lzma2/fast" in iss_text
    assert "FastCompression" not in iss_text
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
