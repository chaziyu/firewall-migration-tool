"""Required native loading and deferred WASM runtime contracts."""

from types import ModuleType

import pytest

from fwmigrate import native_runtime


def test_required_native_extension_missing(monkeypatch):
    def missing(_):
        raise ImportError("missing binary")

    monkeypatch.setattr(native_runtime.importlib, "import_module", missing)
    with pytest.raises(ImportError, match="Required native extension"):
        native_runtime.load_extension("synthetic.missing")


def test_native_runtime_error_propagates(monkeypatch):
    def broken(_):
        raise RuntimeError("broken native call")

    monkeypatch.setattr(native_runtime.importlib, "import_module", broken)
    with pytest.raises(RuntimeError, match="broken native call"):
        native_runtime.load_extension("synthetic.broken")


@pytest.mark.fallback
def test_wasm_deferred_extension_loading(monkeypatch):
    monkeypatch.setattr(native_runtime, "_PENDING", set())
    monkeypatch.setattr(native_runtime, "_FAILED", set())
    monkeypatch.setattr(native_runtime, "_STATUS", {})
    module = ModuleType("synthetic.extension")
    module.API_VERSION = 1
    monkeypatch.setattr(native_runtime.importlib, "import_module", lambda _: module)

    name, missing = "synthetic.extension", "synthetic.missing"
    native_runtime.configure_wasm_extensions([name, missing])
    reference = native_runtime.extension_reference(name)
    failed = native_runtime.extension_reference(missing)
    assert not reference

    native_runtime.complete_wasm_package([name], loaded=True)
    assert reference and reference.API_VERSION == 1

    native_runtime.complete_wasm_package([missing], loaded=False)
    assert not failed
    with pytest.raises(ImportError, match="Required WASM package"):
        native_runtime.load_extension(missing)
