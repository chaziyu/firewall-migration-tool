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
