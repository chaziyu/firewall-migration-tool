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
