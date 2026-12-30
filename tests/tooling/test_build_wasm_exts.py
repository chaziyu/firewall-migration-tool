"""Validate the WASM artifact boundary without invoking a cross-compiler."""
import zipfile

import pytest

from scripts.build.build_wasm_exts import validate_wheel
from scripts.build.build_native_exts import native_extension_modules


def test_wasm_wheel_accepts_only_shared_extension_modules(tmp_path):
    path = tmp_path / "fwmigrate_wasm_extensions-0.0.1-cp314-cp314-pyemscripten_2026_0_wasm32.whl"
    module = next(name for name in native_extension_modules() if name.endswith("._ip_native"))
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(module.replace(".", "/") + ".cpython-314-wasm32-emscripten.so", b"\0asm")
    assert validate_wheel(path) == [module]
    with zipfile.ZipFile(path, "a") as archive:
        archive.writestr("fwmigrate/unauthorized.py", "pass")
    with pytest.raises(ValueError, match="Unexpected"):
        validate_wheel(path)


def test_split_wheel_validation_requires_every_group(tmp_path):
    from scripts.build.build_wasm_exts import GROUPS, WASM_ABI, verify_split

    with pytest.raises(ValueError, match="Missing WASM wheel"):
        verify_split(tmp_path)

    for group, names in GROUPS.items():
        path = tmp_path / f"fwmigrate_wasm_{group}-0.0.1-cp314-cp314-{WASM_ABI}.whl"
        with zipfile.ZipFile(path, "w") as archive:
            for module in native_extension_modules():
                if module.rsplit(".", 1)[-1] in names:
                    archive.writestr(module.replace(".", "/") + ".cpython-314-wasm32-emscripten.so", b"\0asm")
    verify_split(tmp_path)
    next(tmp_path.glob("fwmigrate_wasm_excel-*.whl")).unlink()
    with pytest.raises(ValueError, match="Missing WASM wheel for excel"):
        verify_split(tmp_path)


def test_managed_wheel_manifest_detects_stale_and_corrupt_groups(tmp_path):
    from scripts.build.build_wasm_exts import GROUPS, WASM_ABI
    from scripts.build.prepare_wasm import (
        artifact_name, source_fingerprints, valid_groups, verify_coverage, write_manifest,
    )

    fingerprints = source_fingerprints()
    assert fingerprints == source_fingerprints()
    assert artifact_name(fingerprints) == artifact_name(dict(reversed(list(fingerprints.items()))))
    for group, names in GROUPS.items():
        path = tmp_path / f"fwmigrate_wasm_{group}-0.0.1-cp314-cp314-{WASM_ABI}.whl"
        with zipfile.ZipFile(path, "w") as archive:
            for module in native_extension_modules():
                if module.rsplit(".", 1)[-1] in names:
                    archive.writestr(module.replace(".", "/") + ".cpython-314-wasm32-emscripten.so", b"\0asm")
    assert valid_groups(tmp_path, fingerprints) == {}
    write_manifest(tmp_path, fingerprints)
    assert set(valid_groups(tmp_path, fingerprints)) == set(GROUPS)
    stale = {**fingerprints, "core": "changed"}
    assert set(valid_groups(tmp_path, stale)) == {"tsf", "excel"}
    assert artifact_name(stale) != artifact_name(fingerprints)
    next(tmp_path.glob("fwmigrate_wasm_excel-*.whl")).write_bytes(b"corrupt")
    assert set(valid_groups(tmp_path, fingerprints)) == {"tsf", "core"}
    with pytest.raises(zipfile.BadZipFile):
        verify_coverage(tmp_path)


def test_prepare_reuses_valid_groups_and_recovers_missing_wheel(tmp_path, monkeypatch):
    from scripts.build import prepare_wasm
    from scripts.build.build_wasm_exts import GROUPS, WASM_ABI

    managed = tmp_path / "managed"
    managed.mkdir()
    fingerprints = {group: group + "-source" for group in GROUPS}
    monkeypatch.delenv("FWMIGRATE_WASM_WHEEL", raising=False)
    monkeypatch.setattr(prepare_wasm, "MANAGED", managed)
    monkeypatch.setattr(prepare_wasm, "source_fingerprints", lambda: fingerprints)

    def make_group(directory, group):
        path = directory / f"fwmigrate_wasm_{group}-0.0.1-cp314-cp314-{WASM_ABI}.whl"
        with zipfile.ZipFile(path, "w") as archive:
            for module in native_extension_modules():
                if module.rsplit(".", 1)[-1] in GROUPS[group]:
                    archive.writestr(module.replace(".", "/") + ".cpython-314-wasm32-emscripten.so", b"\0asm")

    for group in GROUPS:
        make_group(managed, group)
    prepare_wasm.write_manifest(managed, fingerprints)
    calls = []

    def download(path, sources):
        calls.append("download")
        assert sources == fingerprints
        return False

    def build(path):
        calls.append("build")
        assert {prepare_wasm.wheel_group(wheel) for wheel in path.glob("*.whl")} == {"tsf", "core"}
        make_group(path, "excel")

    monkeypatch.setattr(prepare_wasm, "ensure_github_cli", lambda: None)
    monkeypatch.setattr(prepare_wasm, "download_matching", download)
    monkeypatch.setattr(prepare_wasm, "build_missing", build)
    prepare_wasm.prepare()
    assert calls == []
    next(managed.glob("fwmigrate_wasm_excel-*.whl")).unlink()
    prepare_wasm.prepare(trigger_remote=False, allow_wsl=True)
    assert calls == ["download", "build"]
    assert set(prepare_wasm.valid_groups(managed, fingerprints)) == set(GROUPS)


def test_prepare_remote_first_does_not_silently_use_wsl(tmp_path, monkeypatch):
    from scripts.build import prepare_wasm
    from scripts.build.build_wasm_exts import GROUPS

    monkeypatch.delenv("FWMIGRATE_WASM_WHEEL", raising=False)
    monkeypatch.setattr(prepare_wasm, "MANAGED", tmp_path / "managed")
    monkeypatch.setattr(prepare_wasm, "source_fingerprints", lambda: {g: g for g in GROUPS})
    monkeypatch.setattr(prepare_wasm, "ensure_github_cli", lambda: None)
    monkeypatch.setattr(prepare_wasm, "download_matching", lambda *_: False)
    monkeypatch.setattr(prepare_wasm, "trigger_remote_wasm_build",
                        lambda: (_ for _ in ()).throw(RuntimeError("remote failed")))
    monkeypatch.setattr(prepare_wasm, "build_missing", lambda *_: pytest.fail("unexpected WSL build"))
    with pytest.raises(RuntimeError, match="remote failed"):
        prepare_wasm.prepare()


def test_remote_build_rejects_unpushed_head(monkeypatch):
    from scripts.build import prepare_wasm

    def git(*args):
        if args[0] == "branch":
            return "main"
        if args[0] == "status":
            return ""
        return "local-head"

    monkeypatch.setattr(prepare_wasm, "_git", git)
    monkeypatch.setattr(prepare_wasm, "_gh_json", lambda _: {"commit": {"sha": "remote-head"}})
    monkeypatch.setattr(prepare_wasm.subprocess, "run", lambda *_a, **_k: pytest.fail("unexpected dispatch"))
    with pytest.raises(RuntimeError, match="does not match"):
        prepare_wasm.trigger_remote_wasm_build()


def test_stage_extension_sources_copies_local_headers_without_compiling_them(tmp_path, monkeypatch):
    from scripts.build import build_native_exts, build_wasm_exts

    repo = tmp_path / "repo"
    hdr_dir = repo / "src/fwmigrate/vendors/fortigate/native/common"
    src_dir = repo / "src/fwmigrate/vendors/fortigate/native/parsing"
    hdr_dir.mkdir(parents=True)
    src_dir.mkdir(parents=True)
    header = hdr_dir / "python_ref.h"
    header.write_text("#pragma once\n", encoding="utf-8")
    cpp = src_dir / "tokenizer.cpp"
    cpp.write_text('#include "../common/python_ref.h"\n', encoding="utf-8")
    stage = tmp_path / "stage"
    stage.mkdir()

    monkeypatch.setattr(build_native_exts, "ROOT", repo)
    monkeypatch.setattr(build_wasm_exts, "ROOT", repo)

    extensions = build_wasm_exts.stage_extension_sources(
        stage,
        [("fwmigrate.vendors.fortigate._fortigate_native", (cpp,))],
    )
    assert extensions == [
        (
            "fwmigrate.vendors.fortigate._fortigate_native",
            ["src/fwmigrate/vendors/fortigate/native/parsing/tokenizer.cpp"],
        )
    ]
    assert (stage / "src/fwmigrate/vendors/fortigate/native/common/python_ref.h").is_file()
    assert (stage / "src/fwmigrate/vendors/fortigate/native/parsing/tokenizer.cpp").is_file()
