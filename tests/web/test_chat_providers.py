"""Provider isolation, synthetic transport and credential persistence regression coverage."""

from __future__ import annotations

import io
import json
import sys
import urllib.error

import pytest

from fwmigrate.web import create_app
from fwmigrate.web_support import chat_credentials, chat_providers, chat_service


LOCAL = "http://127.0.0.1:5000"


@pytest.fixture
def provisioned(monkeypatch):
    monkeypatch.setenv("FWMIGRATE_AI_CTC_ENABLED", "1")
    monkeypatch.setenv("FWMIGRATE_AI_CTC_ALLOW_HTTP", "0")
    monkeypatch.setenv("FWMIGRATE_AI_CTC_BASE_URL", "https://inference.example.invalid/api")
    monkeypatch.setenv("FWMIGRATE_AI_CTC_MODEL", "synthetic-model")
    chat_service.chat_store.clear_all()
    yield
    chat_service.chat_store.clear_all()


def test_ctc_transport_uses_fixed_endpoint_and_bearer_header(provisioned, monkeypatch):
    captured = {}

    class Opener:
        def open(self, request, timeout):
            captured.update(url=request.full_url, auth=request.get_header("Authorization"),
                            payload=json.loads(request.data), timeout=timeout)
            return io.BytesIO(b'{"choices":[{"message":{"content":"OK"}}]}')

    monkeypatch.setattr(chat_providers.urllib.request, "build_opener", lambda *_args: Opener())
    provider = chat_providers.ctc_provider()
    assert provider is not None
    assert chat_providers.call_ctc(provider=provider, api_key="synthetic-token",
                                   messages=[{"role": "user", "content": "Hello"}]) == "OK"
    assert captured["url"] == "https://inference.example.invalid/api/chat/completions"
    assert captured["auth"] == "Bearer synthetic-token"
    assert captured["payload"]["model"] == "synthetic-model"
    assert captured["payload"]["stream"] is False
    assert "synthetic-token" not in json.dumps(captured["payload"])


def test_ctc_requires_https_and_local_mode(provisioned, monkeypatch):
    public = create_app({"TESTING": True, "WEB_MODE": "public"}).test_client()
    assert public.get("/api/chat").get_json()["ctc_available"] is False
    assert public.post("/api/chat/settings", json={"provider": "ctc", "api_key": "synthetic"}).status_code == 403
    local = create_app({"TESTING": True, "WEB_MODE": "local"}).test_client()
    assert local.get("/api/chat", base_url=LOCAL).get_json()["ctc_available"] is True
    monkeypatch.setenv("FWMIGRATE_AI_CTC_BASE_URL", "http://inference.example.invalid/api")
    assert local.get("/api/chat", base_url=LOCAL).get_json()["ctc_available"] is False


def test_local_web_ctc_isolation_and_no_fallback(provisioned, monkeypatch):
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    first, second = app.test_client(), app.test_client()
    calls = []

    def fake_ctc(**kwargs):
        calls.append(kwargs)
        return "Synthetic answer"

    monkeypatch.setattr(chat_providers, "call_ctc", fake_ctc)
    monkeypatch.setattr(chat_service, "_call_gemini", lambda **_kw: pytest.fail("unexpected cloud fallback"))
    assert first.post("/api/chat/settings", base_url=LOCAL,
                      json={"provider": "ctc", "api_key": "synthetic-token", "remember": True}).status_code == 403
    saved = first.post("/api/chat/settings", base_url=LOCAL,
                       json={"provider": "ctc", "api_key": "synthetic-token"}).get_json()
    assert saved["key_status"]["configured"] is True
    assert "synthetic-token" not in json.dumps(saved)
    assert second.get("/api/chat", base_url=LOCAL).get_json()["providers"]["ctc"]["configured"] is False
    assert first.post("/api/chat/test", base_url=LOCAL, json={"provider": "ctc"}).get_json()["ok"]
    assert calls[-1]["messages"] == [{"role": "user", "content": "Reply OK."}]
    payload = {"provider": "ctc", "question": "What is configured?", "vendor": "fortigate",
               "filename": "synthetic.conf", "source_text": "password raw-only-test",
               "preview": {"source_digest": "a", "sections": {"policies": [
                   {"policy_id": 1, "password": "hidden-test", "nested": {"api_key": "nested-test", "raw_extra": {"raw_text": "untyped-test"}}}
               ]}}}
    assert first.post("/api/chat", base_url=LOCAL, json=payload).get_json()["ok"]
    prompt = calls[-1]["messages"][0]["content"]
    assert all(value not in prompt for value in ("hidden-test", "nested-test", "raw-only-test", "untyped-test"))
    payload["preview"]["source_digest"] = "b"
    assert first.post("/api/chat", base_url=LOCAL, json=payload).get_json()["ok"]
    assert len(calls[-1]["messages"]) == 2

    def denied(**kwargs):
        raise urllib.error.HTTPError("https://inference.example.invalid", 401, "secret detail", {}, None)

    monkeypatch.setattr(chat_providers, "call_ctc", denied)
    failed = first.post("/api/chat", base_url=LOCAL, json=payload).get_json()
    assert failed["ok"] is False
    assert "Authentication failed" in failed["reply"]
    assert "secret detail" not in failed["reply"]
    monkeypatch.setenv("FWMIGRATE_AI_CTC_BASE_URL", "https://other.example.invalid/api")
    assert first.post("/api/chat", base_url=LOCAL, json=payload).status_code == 403


def test_desktop_remembered_credentials_restore_and_clear(provisioned, monkeypatch):
    saved = {}
    monkeypatch.setattr(chat_credentials, "available", lambda: True)
    monkeypatch.setattr(chat_credentials, "load", lambda: saved.copy())

    def save(provider, key, identity):
        if key:
            saved[provider] = {"key": key, "identity": identity}
        else:
            saved.pop(provider, None)
        saved["selected"] = provider

    monkeypatch.setattr(chat_credentials, "save", save)
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    desktop = {"fwmigrate.authenticated_desktop": True}
    client = app.test_client()
    assert client.post("/api/chat/settings", base_url=LOCAL, environ_overrides=desktop,
                       json={"provider": "ctc", "api_key": "synthetic-token", "remember": True}).get_json()["key_status"]["remembered"]
    chat_service.chat_store.clear_all()
    restored = app.test_client().get("/api/chat", base_url=LOCAL, environ_overrides=desktop).get_json()
    assert restored["provider"] == "ctc"
    assert restored["key_status"]["remembered"]
    browser = app.test_client().get("/api/chat", base_url=LOCAL).get_json()
    assert browser["can_remember"] is False
    assert browser["providers"]["ctc"]["configured"] is False
    assert client.delete("/api/chat/settings", base_url=LOCAL, environ_overrides=desktop,
                         json={"provider": "ctc"}).status_code == 200
    assert "ctc" not in saved


@pytest.mark.skipif(sys.platform != "win32", reason="Windows DPAPI integration")
def test_real_dpapi_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    key = "synthetic-roundtrip-token"
    chat_credentials.save("ctc", key, "synthetic-provider")
    path = tmp_path / "FirewallMigrationTool" / "ai" / "credentials.dat"
    assert key.encode() not in path.read_bytes()
    assert chat_credentials.load()["ctc"]["key"] == key
    chat_credentials.save("gemini", "synthetic-gemini", "gemini")
    assert chat_credentials.load()["ctc"]["key"] == key
    chat_credentials.save("ctc", None, "synthetic-provider")
    assert "ctc" not in chat_credentials.load()
    assert chat_credentials.load()["gemini"]["key"] == "synthetic-gemini"


@pytest.mark.parametrize("url,allowed", [
    ("http://10.0.0.5:8000/api", True),
    ("http://172.16.0.5/api", True),
    ("http://192.168.0.5/api", True),
    ("http://172.32.0.5/api", False),
    ("http://8.8.8.8/api", False),
    ("http://localhost/api", False),
    ("http://127.0.0.1/api", False),
    ("http://inference.example.invalid/api", False),
    ("http://169.254.169.254/api", False),
    ("http://user:pass@10.0.0.5/api", False),
    ("http://10.0.0.5/api?secret=value", False),
])
def test_temporary_http_requires_opt_in_and_private_ipv4(provisioned, monkeypatch, url, allowed):
    monkeypatch.setenv("FWMIGRATE_AI_CTC_BASE_URL", url)
    assert chat_providers.ctc_provider() is None
    monkeypatch.setenv("FWMIGRATE_AI_CTC_ALLOW_HTTP", "1")
    provider = chat_providers.ctc_provider()
    assert (provider is not None) == allowed
    if provider:
        assert provider.insecure_http


def test_http_compatibility_remains_local_and_reports_warning(provisioned, monkeypatch):
    monkeypatch.setenv("FWMIGRATE_AI_CTC_BASE_URL", "http://10.0.0.5:8000/api")
    monkeypatch.setenv("FWMIGRATE_AI_CTC_ALLOW_HTTP", "1")
    local = create_app({"TESTING": True, "WEB_MODE": "local"}).test_client()
    local_state = local.get("/api/chat", base_url=LOCAL).get_json()
    assert local_state["ctc_available"] and local_state["ctc_insecure_http"]
    public = create_app({"TESTING": True, "WEB_MODE": "public"}).test_client()
    public_state = public.get("/api/chat").get_json()
    assert not public_state["ctc_available"] and not public_state["ctc_insecure_http"]
    assert public.post("/api/chat/settings", json={"provider": "ctc", "api_key": "synthetic"}).status_code == 403


def test_shared_local_http_provisioning_and_environment_override(tmp_path, monkeypatch):
    for name in ("ENABLED", "BASE_URL", "MODEL", "TIMEOUT", "ALLOW_HTTP"):
        monkeypatch.delenv("FWMIGRATE_AI_CTC_" + name, raising=False)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    path = tmp_path / "FirewallMigrationTool" / "ai" / "provider.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({
        "enabled": 1, "base_url": "http://10.0.0.5/api", "model": "synthetic-model", "allow_http": 1,
    }), encoding="utf-8")
    assert chat_providers.ctc_provider().insecure_http
    local = create_app({"TESTING": True, "WEB_MODE": "local"}).test_client()
    state = local.get("/api/chat", base_url=LOCAL).get_json()
    assert state["ctc_available"] and not state["can_remember"]
    desktop = local.get("/api/chat", base_url=LOCAL, environ_overrides={"fwmigrate.authenticated_desktop": True}).get_json()
    assert desktop["ctc_available"]
    public = create_app({"TESTING": True, "WEB_MODE": "public"}).test_client()
    assert not public.get("/api/chat").get_json()["ctc_available"]
    monkeypatch.setenv("FWMIGRATE_AI_CTC_ALLOW_HTTP", "0")
    assert chat_providers.ctc_provider() is None


def test_provider_json_rejects_credential_fields_and_accepts_bom(tmp_path, monkeypatch):
    for name in ("ENABLED", "BASE_URL", "MODEL", "TIMEOUT", "ALLOW_HTTP"):
        monkeypatch.delenv("FWMIGRATE_AI_CTC_" + name, raising=False)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    path = chat_providers.provider_config_path()
    path.parent.mkdir(parents=True)
    config = {"enabled": 1, "base_url": "https://inference.example.invalid/api", "model": "synthetic"}
    path.write_text(json.dumps(config), encoding="utf-8-sig")
    assert chat_providers.ctc_provider() is not None
    path.write_text(json.dumps({**config, "api_key": "synthetic-secret"}), encoding="utf-8")
    with pytest.raises(ValueError):
        chat_providers.read_provider_config(path)
    assert chat_providers.ctc_provider() is None


def test_one_time_local_setup_writes_only_provider_metadata(tmp_path, monkeypatch):
    from scripts.web.configure_ctc import save_configuration

    for name in ("ENABLED", "BASE_URL", "MODEL", "TIMEOUT", "ALLOW_HTTP"):
        monkeypatch.delenv("FWMIGRATE_AI_CTC_" + name, raising=False)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    path = chat_providers.provider_config_path()
    save_configuration(path, base_url="https://inference.example.invalid/api/", model="synthetic")
    assert chat_providers.read_provider_config(path) == {
        "enabled": 1, "base_url": "https://inference.example.invalid/api", "model": "synthetic",
        "allow_http": 0, "timeout": 300,
    }
    original = path.read_bytes()
    with pytest.raises(ValueError):
        save_configuration(path, base_url="http://10.0.0.5/api", model="synthetic")
    assert path.read_bytes() == original
    save_configuration(path, base_url="http://10.0.0.5/api", model="synthetic", allow_http=True)
    assert chat_providers.ctc_provider().insecure_http
    assert not path.with_name("credentials.dat").exists()
