import sysconfig
from types import ModuleType

import pytest

pytestmark = pytest.mark.packaging

from scripts.build.build_native_exts import ROOT, _EXTENSIONS, _build_fingerprint, _extension_output_path, native_extension_modules
from scripts.build.verify_native_runtime import _validate_module


def test_native_build_fingerprint_tracks_quoted_header_dependencies(tmp_path):
    header = tmp_path / "kernel.h"
    source = tmp_path / "kernel.cpp"
    header.write_text("#define VALUE 1\n", encoding="utf-8")
    source.write_text('#include "kernel.h"\n', encoding="utf-8")

    before = _build_fingerprint((source,))
    header.write_text("#define VALUE 2\n", encoding="utf-8")

    assert _build_fingerprint((source,)) != before


def test_native_module_list_is_derived_from_build_manifest():
    expected = [
        ".".join((*sources[0].parent.relative_to(ROOT / "src").parts, name))
        for name, sources in _EXTENSIONS
    ]
    assert len(expected) == 7
    assert native_extension_modules() == tuple(expected)


def test_native_output_root_is_the_fwmigrate_package_directory(tmp_path):
    source = ROOT / "src/fwmigrate/tsf/_tsf_native.cpp"
    package_root = tmp_path / "site-packages/fwmigrate"

    assert _extension_output_path("_tsf_native", source, ".so", package_root) == (
        package_root / "tsf/_tsf_native.so"
    )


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
