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


@pytest.mark.native
@pytest.mark.parity
def test_native_sanitization_smoke():
    from fwmigrate.sanitization import _sanitize_native, config_anonymizer, secret_redaction

    assert _sanitize_native.is_sensitive_key("password")
    raw = "username admin password 0 synthetic-secret"
    redacted = secret_redaction.sanitize_raw_text(raw)
    assert "synthetic-secret" not in redacted
    assert redacted == secret_redaction._py_sanitize_raw_text(raw)

    result = config_anonymizer.sanitize_config(
        "config firewall address\n edit Web\n  set subnet 52.10.20.30 255.255.255.255\n next\nend\n",
        options=config_anonymizer.SanitizeOptions(mode="full_anonymize", shift_private_ips=True),
        vendor="fortigate",
    )
    assert "52.10.20.30" not in result.sanitized_text


@pytest.mark.native
@pytest.mark.parity
def test_native_ip_processing_smoke():
    from fwmigrate.analysis.objects import _ip_native, ip_match

    raw = "10.0.0.0/24"
    assert ip_match.parse_ipv4_range(raw) is not None
    assert ip_match.parse_ipv4_range(raw) == ip_match._py_parse_ipv4_range(raw)
    assert _ip_native.intervals_overlap_u64([(10, 20)], [(20, 30)])
    assert not _ip_native.intervals_overlap_u64([(10, 20)], [(21, 30)])
