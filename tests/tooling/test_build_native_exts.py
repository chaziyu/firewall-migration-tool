import subprocess
import sys
import sysconfig
from types import ModuleType, SimpleNamespace

import pytest

pytestmark = pytest.mark.packaging

from scripts.build import build_native_exts
from scripts.build.build_native_exts import (
    ROOT,
    _EXTENSIONS,
    _build_fingerprint,
    _extension_output_path,
    _local_dependencies,
    native_extension_modules,
)
from scripts.build.verify_native_runtime import _REQUIRED_CALLABLES, _validate_module


def test_native_build_fingerprint_tracks_quoted_header_dependencies(tmp_path):
    header = tmp_path / "kernel.h"
    source = tmp_path / "kernel.cpp"
    header.write_text("#define VALUE 1\n", encoding="utf-8")
    source.write_text('#include "kernel.h"\n', encoding="utf-8")

    before = _build_fingerprint((source,), module="fwmigrate.example._example_native")
    header.write_text("#define VALUE 2\n", encoding="utf-8")

    assert _build_fingerprint((source,), module="fwmigrate.example._example_native") != before


def test_native_build_fingerprint_tracks_module_identity(tmp_path):
    source = tmp_path / "kernel.cpp"
    source.write_text("int ok = 1;\n", encoding="utf-8")

    assert _build_fingerprint((source,), module="fwmigrate.a._native") != _build_fingerprint(
        (source,), module="fwmigrate.b._native"
    )


def test_local_dependencies_rejects_unresolved_quoted_include(tmp_path):
    source = tmp_path / "broken.cpp"
    source.write_text('#include "missing_local.h"\n', encoding="utf-8")

    with pytest.raises(FileNotFoundError, match="missing_local.h"):
        _local_dependencies((source,))


def test_native_module_list_is_derived_from_build_manifest():
    expected = [spec.module for spec in _EXTENSIONS]
    assert len(expected) == 8
    assert native_extension_modules() == tuple(expected)


def test_native_output_root_is_the_fwmigrate_package_directory(tmp_path):
    package_root = tmp_path / "site-packages/fwmigrate"

    assert _extension_output_path("fwmigrate.tsf._tsf_native", ".so", package_root) == (
        package_root / "tsf/_tsf_native.so"
    )
    assert _extension_output_path(
        "fwmigrate.vendors.fortigate._fortigate_native", ".pyd", package_root
    ) == (package_root / "vendors/fortigate/_fortigate_native.pyd")
    assert _extension_output_path(
        "fwmigrate.vendors.fortigate._fortigate_native", ".pyd", None
    ) == (ROOT / "src/fwmigrate/vendors/fortigate/_fortigate_native.pyd")


def _fake_extension(module_name, path, exports=()):
    module = ModuleType(module_name)
    module.__file__ = str(path)
    module.__spec__ = type("Spec", (), {"loader": object()})()
    for export in exports:
        setattr(module, export, lambda: None)
    return module


def test_native_verifier_rejects_fake_python_module(tmp_path):
    module_name = "fwmigrate.tsf._tsf_native"
    root = tmp_path / "site-packages"
    module = _fake_extension(module_name, root / "fwmigrate/tsf/_tsf_native.py", ("index_preview_offsets",))
    with pytest.raises(ImportError, match="binary extension"):
        _validate_module(module, module_name, root)


def test_native_verifier_rejects_extension_outside_expected_package(tmp_path):
    module_name = "fwmigrate.tsf._tsf_native"
    root = tmp_path / "site-packages"
    suffix = sysconfig.get_config_var("EXT_SUFFIX")
    module = _fake_extension(module_name, root / "wrong/_tsf_native{suffix}".format(suffix=suffix), ("index_preview_offsets",))
    with pytest.raises(ImportError, match="expected installation package"):
        _validate_module(module, module_name, root)


def test_native_verifier_rejects_missing_callable_export(tmp_path):
    module_name = "fwmigrate.tsf._tsf_native"
    root = tmp_path / "site-packages"
    suffix = sysconfig.get_config_var("EXT_SUFFIX")
    module = _fake_extension(module_name, root / f"fwmigrate/tsf/_tsf_native{suffix}")
    with pytest.raises(ImportError, match="missing required callable"):
        _validate_module(module, module_name, root)


def test_authoritative_native_manifest_covers_all_cpp_sources_without_duplicates():
    modules = [spec.module for spec in _EXTENSIONS]
    short_names = [spec.short_name for spec in _EXTENSIONS]
    sources = [path.resolve() for spec in _EXTENSIONS for path in spec.sources]
    disk_cpps = sorted(path.resolve() for path in (ROOT / "src/fwmigrate").rglob("*.cpp"))

    assert len(short_names) == len(set(short_names)) == 8
    assert len(modules) == len(set(modules)) == 8
    assert len(sources) == len(set(sources))
    assert all(path.is_file() for path in sources)
    assert sorted(sources) == disk_cpps

    assert native_extension_modules() == tuple(modules)
    assert "fwmigrate.analysis.objects._reference_graph_native" in modules
    for spec in _EXTENSIONS:
        stems = [path.stem.lower() for path in spec.sources]
        assert len(stems) == len(set(stems)), f"Duplicate object basename in {spec.module}"
        deps = _local_dependencies(spec.sources)
        assert all(path.is_file() for path in deps)


def test_verify_native_runtime_manifest_matches_build_manifest():
    modules = native_extension_modules()
    assert set(_REQUIRED_CALLABLES) == set(modules)
    for mod_name, callables in _REQUIRED_CALLABLES.items():
        assert callables, f"{mod_name} must require at least one callable"
        assert len(callables) == len(set(callables)), f"Duplicate callable in {mod_name}"


def test_importing_build_manifests_does_not_compile_or_import_runtime():
    code = "\n".join((
        "import subprocess, sys",
        "def _fail(*args, **kwargs): raise AssertionError('Unexpected subprocess call on import')",
        "subprocess.run = _fail",
        "import scripts.build.build_native_exts as bne",
        "import scripts.build.build_nuitka_modules as bnm",
        "import scripts.build.verify_native_runtime as vnr",
        "assert bnm.NATIVE_EXTENSIONS == bne.native_extension_modules()",
        "assert 'fwmigrate' not in sys.modules",
        "assert not [m for m in sys.modules if m.startswith('fwmigrate.')]",
    ))
    subprocess.run([sys.executable, "-c", code], cwd=ROOT, check=True, timeout=30)


def test_build_extension_linux_command_and_output_path(tmp_path, monkeypatch):
    src_pkg = tmp_path / "src/fwmigrate/tsf"
    src_pkg.mkdir(parents=True)
    cpp = src_pkg / "_tsf_native.cpp"
    cpp.write_text("int ok = 1;\n", encoding="utf-8")
    out_root = tmp_path / "site-packages/fwmigrate"
    inc_dir = tmp_path / "include"
    inc_dir.mkdir()

    monkeypatch.setattr(build_native_exts, "ROOT", tmp_path)
    monkeypatch.setattr(build_native_exts, "os", SimpleNamespace(name="posix"))
    monkeypatch.setattr(build_native_exts.sys, "platform", "linux")
    monkeypatch.setattr(build_native_exts.sysconfig, "get_config_var", lambda key: ".cpython-314-x86_64-linux-gnu.so" if key == "EXT_SUFFIX" else "/usr/lib")
    monkeypatch.setattr(build_native_exts.sysconfig, "get_path", lambda key: str(inc_dir) if key == "include" else str(tmp_path))
    monkeypatch.setattr(build_native_exts.shutil, "which", lambda tool: "/usr/bin/g++" if tool == "c++" else None)
    monkeypatch.setattr(build_native_exts, "_compiler_identity", lambda: "/usr/bin/g++\ng++ (Debian) 14.2.0")

    recorded: list[list[str]] = []

    class _Proc:
        returncode = 0
        stdout = "g++ (Debian) 14.2.0\n"
        stderr = ""

    def _fake_run(cmd, **kwargs):
        recorded.append(list(cmd))
        return _Proc()

    monkeypatch.setattr(build_native_exts.subprocess, "run", _fake_run)
    out = build_native_exts.build_extension(
        "fwmigrate.tsf._tsf_native",
        cpp,
        obj_root=tmp_path / "obj",
        output_root=out_root,
        force=True,
    )

    assert out == out_root / "tsf/_tsf_native.cpython-314-x86_64-linux-gnu.so"
    compile_cmd = recorded[-1]
    assert compile_cmd[:5] == ["/usr/bin/g++", "-O3", "-std=c++17", "-shared", "-fPIC"]
    assert f"-I{inc_dir}" in compile_cmd
    assert str(out) in compile_cmd


def test_build_extension_nested_multi_source_uses_module_output_path(tmp_path, monkeypatch):
    nested_dir = tmp_path / "src/fwmigrate/vendors/fortigate/native/parsing"
    nested_dir.mkdir(parents=True)
    header = nested_dir / "helper.h"
    header.write_text("#pragma once\n", encoding="utf-8")
    src_a = nested_dir / "unit_a.cpp"
    src_a.write_text('#include "helper.h"\nint a = 1;\n', encoding="utf-8")
    src_b = nested_dir / "unit_b.cpp"
    src_b.write_text("int b = 2;\n", encoding="utf-8")
    out_root = tmp_path / "site-packages/fwmigrate"
    inc_dir = tmp_path / "include"
    inc_dir.mkdir()

    monkeypatch.setattr(build_native_exts, "ROOT", tmp_path)
    monkeypatch.setattr(build_native_exts, "os", SimpleNamespace(name="posix"))
    monkeypatch.setattr(build_native_exts.sys, "platform", "linux")
    monkeypatch.setattr(build_native_exts.sysconfig, "get_config_var", lambda key: ".cpython-314-x86_64-linux-gnu.so" if key == "EXT_SUFFIX" else "/usr/lib")
    monkeypatch.setattr(build_native_exts.sysconfig, "get_path", lambda key: str(inc_dir) if key == "include" else str(tmp_path))
    monkeypatch.setattr(build_native_exts.shutil, "which", lambda tool: "/usr/bin/g++" if tool == "c++" else None)
    monkeypatch.setattr(build_native_exts, "_compiler_identity", lambda: "/usr/bin/g++\ng++ (Debian) 14.2.0")

    recorded: list[list[str]] = []

    class _Proc:
        returncode = 0
        stdout = "g++ (Debian) 14.2.0\n"
        stderr = ""

    monkeypatch.setattr(build_native_exts.subprocess, "run", lambda cmd, **kwargs: (recorded.append(list(cmd)), _Proc())[1])
    out = build_native_exts.build_extension(
        "fwmigrate.vendors.fortigate._fortigate_native",
        (src_a, src_b),
        obj_root=tmp_path / "obj",
        output_root=out_root,
        force=True,
    )
    assert out == out_root / "vendors/fortigate/_fortigate_native.cpython-314-x86_64-linux-gnu.so"
    assert str(src_a) in recorded[-1]
    assert str(src_b) in recorded[-1]
    assert str(header) not in recorded[-1]


def test_build_extension_rejects_duplicate_object_basenames(tmp_path):
    a_dir = tmp_path / "a"
    b_dir = tmp_path / "b"
    a_dir.mkdir()
    b_dir.mkdir()
    src_a = a_dir / "same.cpp"
    src_b = b_dir / "same.cpp"
    src_a.write_text("int a = 1;\n", encoding="utf-8")
    src_b.write_text("int b = 2;\n", encoding="utf-8")

    with pytest.raises(ValueError, match="Duplicate C\\+\\+ object basename"):
        build_native_exts.build_extension(
            "fwmigrate.vendors.fortigate._fortigate_native",
            (src_a, src_b),
            obj_root=tmp_path / "obj",
        )


def test_fortigate_native_layout_has_sole_module_init_and_no_legacy_monolith():
    fortigate_dir = ROOT / "src/fwmigrate/vendors/fortigate"
    assert not (fortigate_dir / "_fortigate_native.cpp").exists()
    native_dir = fortigate_dir / "native"
    cpp_files = sorted(native_dir.rglob("*.cpp"))
    assert len(cpp_files) == 7
    init_defs = [
        path for path in cpp_files
        if "PyInit__fortigate_native" in path.read_text(encoding="utf-8")
    ]
    assert init_defs == [native_dir / "module.cpp"]
    # Tokenizer and compact AST storage/parser must not depend on bindings or Python_ref.
    for pure_unit in ("tokenizer.cpp", "compact_ast.cpp", "compact_parser.cpp"):
        text = (native_dir / "parsing" / pure_unit).read_text(encoding="utf-8")
        assert "entrypoints.h" not in text
        assert "python_ref.h" not in text


def test_verify_native_runtime_defaults_install_root_via_fwmigrate_file(monkeypatch):
    from scripts.build import verify_native_runtime

    seen: list[object] = []

    def _fake_verify(install_root):
        seen.append(install_root)
        return [{"module": "fwmigrate.tsf._tsf_native"}]

    monkeypatch.setattr(verify_native_runtime, "verify_native_runtime", _fake_verify)
    assert verify_native_runtime.main([]) == 0
    assert seen == [ROOT / "src"]
