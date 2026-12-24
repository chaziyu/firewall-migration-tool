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
    assert captured["payload"]["reasoning_effort"] == "high"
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
    assert first.post("/api/chat/settings", base_url=LOCAL, json={"provider": "gemini", "api_key": "synthetic"}).status_code == 403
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
    legacy = chat_credentials.load()
    legacy["gemini"] = {"key": "synthetic-legacy", "identity": "gemini"}
    chat_credentials._write(legacy)
    assert chat_credentials.load()["ctc"]["key"] == key
    chat_credentials.save("ctc", None, "synthetic-provider")
    assert "ctc" not in chat_credentials.load()
    assert "gemini" not in chat_credentials.load()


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


@pytest.fixture
def imported_profile(tmp_path, monkeypatch):
    """Exercise the real persistence path with a synthetic reversible DPAPI stand-in."""
    for name in ("ENABLED", "BASE_URL", "MODEL", "TIMEOUT", "ALLOW_HTTP"):
        monkeypatch.delenv("FWMIGRATE_AI_CTC_" + name, raising=False)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setattr(chat_credentials, "available", lambda: True)
    monkeypatch.setattr(chat_credentials, "_crypt", lambda data, *, decrypt: bytes(b ^ 0xA5 for b in data))
    chat_service.chat_store.clear_all()
    yield {
        "schema_version": 1, "provider": "ctc", "enabled": 1,
        "base_url": "http://10.0.0.5/api", "model": "synthetic-model",
        "api_key": "synthetic-provisioning-token", "timeout": 300, "allow_http": 1,
    }
    chat_service.chat_store.clear_all()


def test_local_import_restores_in_desktop_and_replaces_existing_sessions(imported_profile, monkeypatch):
    auth = {"X-FWMigrate-Local-AI": "synthetic-launch-capability"}
    desktop = {"fwmigrate.authenticated_desktop": True}
    app = create_app({"TESTING": True, "WEB_MODE": "local", "LOCAL_AI_TOKEN": auth["X-FWMigrate-Local-AI"]})
    browser = app.test_client()
    assert browser.get("/api/chat", base_url=LOCAL, headers=auth).get_json()["ctc_import_allowed"]
    response = browser.post("/api/chat/provisioning", base_url=LOCAL, headers=auth, json=imported_profile)
    assert response.status_code == 200
    result = response.get_json()
    assert result["provider"] == "ctc" and result["ctc_imported"] and result["ctc_insecure_http"]
    assert result["key_status"]["remembered"]
    assert imported_profile["api_key"] not in response.get_data(as_text=True)
    assert not chat_providers.provider_config_path().exists()
    assert imported_profile["api_key"].encode() not in chat_credentials._path().read_bytes()

    # Same cookie without the launch capability must not unlock the stored token.
    assert browser.get("/api/chat", base_url=LOCAL).status_code == 403
    assert browser.post("/api/chat/test", base_url=LOCAL, json={"provider": "ctc"}).status_code == 403
    assert browser.delete("/api/chat/provisioning", base_url=LOCAL).status_code == 403
    assert browser.post("/api/chat/provisioning", base_url=LOCAL,
                        headers={**auth, "Origin": "http://untrusted.invalid"}, json=imported_profile).status_code == 403

    # New sessions on either trusted surface restore the same protected record.
    chat_service.chat_store.clear_all()
    exe = create_app({"TESTING": True, "WEB_MODE": "local"}).test_client()
    assert exe.get("/api/chat", base_url=LOCAL, environ_overrides=desktop).get_json()["key_status"]["remembered"]
    assert browser.get("/api/chat", base_url=LOCAL, headers=auth).get_json()["key_status"]["remembered"]
    sent = []
    monkeypatch.setattr(chat_providers, "call_ctc", lambda **kwargs: sent.append(kwargs) or "OK")
    replacement = {**imported_profile, "api_key": "synthetic-rotated-token"}
    assert browser.post("/api/chat/provisioning", base_url=LOCAL, headers=auth, json=replacement).status_code == 200
    assert exe.post("/api/chat/test", base_url=LOCAL, environ_overrides=desktop, json={"provider": "ctc"}).get_json()["ok"]
    assert sent[-1]["api_key"] == replacement["api_key"]
    assert browser.delete("/api/chat/provisioning", base_url=LOCAL, headers=auth).status_code == 200
    restored = exe.get("/api/chat", base_url=LOCAL, environ_overrides=desktop).get_json()
    assert not restored["ctc_imported"] and not restored["providers"]["ctc"]["configured"]


def test_import_rejects_public_lan_plain_local_and_conflicting_overrides(imported_profile, monkeypatch):
    for config in ({"WEB_MODE": "public"}, {"WEB_MODE": "local"}):
        client = create_app({"TESTING": True, **config}).test_client()
        assert client.post("/api/chat/provisioning", base_url=LOCAL, json=imported_profile).status_code == 403
        assert client.delete("/api/chat/provisioning", base_url=LOCAL).status_code == 403
    client = create_app({"TESTING": True, "WEB_MODE": "local"}).test_client()
    desktop = {"fwmigrate.authenticated_desktop": True}
    monkeypatch.setenv("FWMIGRATE_AI_CTC_BASE_URL", "https://10.0.0.6/api")
    response = client.post("/api/chat/provisioning", base_url=LOCAL, environ_overrides=desktop, json=imported_profile)
    assert response.status_code == 400
    assert not chat_credentials._path().exists()


@pytest.mark.parametrize("change", [
    {"schema_version": 2}, {"provider": "gemini"}, {"api_key": ""}, {"api_key": "x\nheader"},
    {"base_url": "http://127.0.0.1/api"}, {"base_url": "http://169.254.169.254/api"},
    {"base_url": "https://example.invalid/api"}, {"base_url": "https://8.8.8.8/api"},
    {"base_url": "http://10.0.0.5/api/chat/completions"}, {"allow_http": 0},
    {"base_url": "http://user:pass@10.0.0.5/api"}, {"extra": "unsupported"},
])
def test_invalid_provisioning_cannot_replace_existing_record(imported_profile, change):
    metadata, provider, key = chat_providers.parse_provisioning(imported_profile)
    chat_credentials.save_provisioning(metadata, key, provider.identity)
    before = chat_credentials._path().read_bytes()
    client = create_app({"TESTING": True, "WEB_MODE": "local"}).test_client()
    response = client.post("/api/chat/provisioning", base_url=LOCAL,
                           environ_overrides={"fwmigrate.authenticated_desktop": True},
                           json={**imported_profile, **change})
    assert response.status_code == 400
    assert imported_profile["api_key"] not in response.get_data(as_text=True)
    assert chat_credentials._path().read_bytes() == before


def test_focused_context_prioritizes_findings_and_reports_omissions():
    preview = {"sections": {
        "addresses": [{"name": "address-" + str(i), "comment": "x" * 1000} for i in range(3000)],
        "validation": [
            {"severity": "warning", "object_name": "warning-only"},
            {"severity": "critical", "object_name": "critical-first", "message": "Disabled; verify intent"},
        ],
        "unresolved_references": [{"name": "missing-reference", "password": "synthetic-secret"}],
    }, "deferred_sections": {"policies": 2000}}
    summary = chat_service.build_config_summary(vendor="fortigate", filename="synthetic.conf",
                                               preview=preview, question="List validation errors and unresolved references")
    assert len(summary) <= chat_service.MAX_SUMMARY_CHARS == 50_000
    assert summary.index("critical-first") < summary.index("warning-only")
    assert "missing-reference" in summary
    assert "synthetic-secret" not in summary
    assert "address-2999" not in summary
    assert "policies=2000" in summary
    assert chat_service.output_token_budget("Summarize routes") == 8192
    assert chat_service.output_token_budget("Detailed analysis") == 16384
    history = [{"role": "user", "content": "x" * 4000} for _ in range(10)]
    assert len(chat_service.bounded_history(history)) == 4


def test_chat_uses_authorized_source_digest_and_reuses_focused_context(provisioned, monkeypatch):
    chat_service.chat_store.clear_all()
    prompts = []
    monkeypatch.setattr(chat_providers, "call_ctc", lambda **kwargs: prompts.append(kwargs) or "OK")
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    client = app.test_client()
    assert client.post("/api/chat/settings", base_url=LOCAL, json={"api_key": "synthetic-token"}).status_code == 200
    upload = client.post("/api/preview", base_url=LOCAL, data={
        "file": (io.BytesIO(b"config system global\n    set hostname FG-SYNTHETIC\nend\n"), "synthetic.conf"),
        "source_vendor": "fortigate", "defer_details": "true",
    }).get_json()
    assert upload["success"]
    payload = {"vendor": "fortigate", "filename": "synthetic.conf", "provider": "ctc",
               "source_digest": upload["source_digest"], "evidence_id": upload.get("evidence_id"),
               "question": "Summarize validation findings"}
    first = client.post("/api/chat", base_url=LOCAL, json=payload)
    assert first.status_code == 200 and first.get_json()["ok"]
    assert not first.get_json()["timing"]["context_cache_hit"]
    second = client.post("/api/chat", base_url=LOCAL, json=payload).get_json()
    assert second["timing"]["context_cache_hit"]
    assert second["timing"]["context_chars"] <= 50_000
    assert len(second["history"]) == 4
    third = client.post("/api/chat", base_url=LOCAL, json={**payload, "question": "Summarize routing"}).get_json()
    assert third["ok"] and len(third["history"]) == 6
    assert not third["timing"]["context_cache_hit"]
    assert len(prompts) == 3
    scope = {key: payload[key] for key in ("vendor", "filename", "source_digest", "evidence_id")}
    scope["scope"] = "source"
    restored = client.get("/api/chat", base_url=LOCAL, query_string=scope).json
    assert restored["history"] == third["history"]
    assert client.get("/api/chat", base_url=LOCAL, query_string={**scope, "source_digest": "different"}).json["history"] == []
    assert client.get("/api/chat", base_url=LOCAL, query_string={**scope, "evidence_id": "different"}).json["history"] == []
    assert client.get("/api/chat", base_url=LOCAL, query_string=scope).json["history"] == third["history"]
    outsider = app.test_client()
    assert outsider.get("/api/chat", base_url=LOCAL, query_string=scope).json["history"] == []
    denied = outsider.post("/api/chat", base_url=LOCAL, json=payload)
    assert denied.status_code == 410
    assert len(prompts) == 3
    assert client.delete("/api/chat?workspace_reset=1", base_url=LOCAL).status_code == 200
    cleared = client.get("/api/chat", base_url=LOCAL, query_string=scope).json
    assert cleared["history"] == [] and cleared["context_digest"] is None
    assert cleared["key_status"]["configured"]
    chat_service.chat_store.clear_all()



def test_workspace_reset_discards_inflight_chat_without_losing_credentials(provisioned, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    chat_service.chat_store.clear_all()
    entered, release = Event(), Event()

    def fake_ctc(**kwargs):
        entered.set()
        assert release.wait(5)
        return "Discarded answer"

    monkeypatch.setattr(chat_providers, "call_ctc", fake_ctc)
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    client = app.test_client()
    assert client.post("/api/chat/settings", base_url=LOCAL, json={"api_key": "synthetic-token"}).status_code == 200
    sid = client.get_cookie("fwmigrate_chat_sid", domain="127.0.0.1").value
    other = app.test_client()
    other.set_cookie("fwmigrate_chat_sid", sid, domain="127.0.0.1")
    payload = {"vendor": "fortigate", "filename": "synthetic.conf", "provider": "ctc",
               "question": "Explain policies", "preview": {"sections": {"policies": [{"name": "test"}]}}}
    try:
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(client.post, "/api/chat", base_url=LOCAL, json=payload)
            try:
                assert entered.wait(5)
                assert other.delete("/api/chat?workspace_reset=1", base_url=LOCAL).status_code == 202
            finally:
                release.set()
            assert future.result(timeout=5).status_code == 409
        state = other.get("/api/chat", base_url=LOCAL).json
        assert state["history"] == [] and state["context_digest"] is None
        assert state["key_status"]["configured"]
    finally:
        chat_service.chat_store.clear_all()


def test_follow_up_retains_vip_context_and_prioritizes_mapped_address():
    history = [{"role": "user", "content": "VIP maps to 192.0.2.5, can SSH reach the switch?"},
               {"role": "assistant", "content": "Unverified 192.0.2.99"}]
    focus = chat_service.retrieval_question("this should not happen is it", history)
    assert "192.0.2.5" in focus
    assert "192.0.2.99" not in focus
    assert "vips" in chat_service.context_sections(focus)
    rows = [{"name": f"unrelated-{index}", "mappedip": ["198.51.100.1"]} for index in range(150)]
    rows.append({"name": "target", "mappedip": ["192.0.2.5"]})
    assert chat_service._rank_rows(rows, "vips", focus)[0]["name"] == "target"
    assert chat_service.retrieval_question("Summarize routing", history) == "Summarize routing"


def test_reasoning_falls_back_only_on_explicit_rejection(provisioned, monkeypatch):
    captured = []
    monkeypatch.setattr(chat_providers, "_rejected_reasoning", chat_providers.OrderedDict())

    class Opener:
        def open(self, request, timeout):
            payload = json.loads(request.data)
            captured.append(payload)
            if "reasoning_effort" in payload:
                error = {"error": {"param": "reasoning_effort", "code": "unsupported_parameter"}}
                raise urllib.error.HTTPError(request.full_url, 400, "bad request", {},
                                             io.BytesIO(json.dumps(error).encode()))
            return io.BytesIO(b'{"choices":[{"message":{"content":"OK"}}]}')

    monkeypatch.setattr(chat_providers.urllib.request, "build_opener", lambda *_args: Opener())
    provider = chat_providers.ctc_provider()
    assert provider is not None
    args = {"provider": provider, "api_key": "synthetic-token", "messages": [{"role": "user", "content": "Hello"}]}
    assert chat_providers.call_ctc(**args) == "OK"
    assert chat_providers.call_ctc(**args) == "OK"
    assert captured[0]["reasoning_effort"] == "high"
    assert all("reasoning_effort" not in row for row in captured[1:])
    assert len(captured) == 3
    assert chat_providers.effective_reasoning_effort(provider) == "off"


def test_reasoning_provisioning_validation(imported_profile):
    for effort in ("low", "medium", "high", "off"):
        metadata, provider, _ = chat_providers.parse_provisioning({**imported_profile, "reasoning_effort": effort})
        assert metadata["reasoning_effort"] == provider.reasoning_effort == effort
    with pytest.raises(ValueError):
        chat_providers.parse_provisioning({**imported_profile, "reasoning_effort": "invalid"})


def test_vip_relationship_prioritizes_exact_scoped_policy():
    from fwmigrate.web_support.chat_analysis import matched_vip_rows, related_policy_keys

    vips = [{"name": "External SSH", "vdom": "branch", "mappedip": ["192.0.2.5"], "vip_policy_ids": [123]}]
    question = "Can SSH reach 192.0.2.5?"
    keys = related_policy_keys(matched_vip_rows(vips, question))
    assert keys == {("branch", "123")}
    policies = [{"policy_id": 123, "vdom": "other"}, {"policy_id": 123, "vdom": "branch"}]
    assert chat_service._rank_rows(policies, "policies", question, keys) == [policies[1]]


def test_packet_trace_requires_unambiguous_inputs():
    from fwmigrate.web_support.chat_analysis import _packet_inputs

    assert _packet_inputs("Can SSH reach 192.0.2.5?") is None
    assert _packet_inputs("SSH from 198.51.100.1 to 192.0.2.5") == {
        "src_ip": "198.51.100.1", "dst_ip": "192.0.2.5", "dst_port": "22", "protocol": "tcp"}
    assert _packet_inputs("SSH from 198.51.100.1 to 192.0.2.5 and source 198.51.100.2") is None


def test_completion_diagnostics_and_truncation():
    diagnostics = {}
    body = {"choices": [{"finish_reason": "length", "message": {"content": "Partial answer", "reasoning_content": "never expose"}}],
            "usage": {"prompt_tokens": 100, "completion_tokens": 200, "total_tokens": 300,
                      "completion_tokens_details": {"reasoning_tokens": 150}}}
    assert chat_providers._completion(body, diagnostics) == "Partial answer"
    assert diagnostics == {"prompt_tokens": 100, "completion_tokens": 200, "total_tokens": 300,
                           "reasoning_tokens": 150, "finish_reason": "length", "truncated": True}
    body["choices"][0]["message"]["content"] = None
    with pytest.raises(chat_providers.CtcResponseError, match="generation limit"):
        chat_providers._completion(body, {})
    with pytest.raises(chat_providers.CtcResponseError, match="did not contain"):
        chat_providers._completion({"choices": []}, {})


def test_generation_budget_provisioning_and_legacy_profile(imported_profile, monkeypatch):
    metadata, provider, _ = chat_providers.parse_provisioning(imported_profile)
    assert provider.reasoning_effort == "high"
    assert provider.generation_tokens == 8192 and provider.detailed_generation_tokens == 16384
    assert provider.context_chars == 20000
    legacy = {key: value for key, value in metadata.items()
              if key not in ("generation_tokens", "detailed_generation_tokens", "context_chars")}
    legacy["reasoning_effort"] = "medium"
    assert chat_providers.ctc_provider(legacy).reasoning_effort == "high"
    configured, medium, _ = chat_providers.parse_provisioning({**imported_profile, "reasoning_effort": "medium",
                                                               "generation_tokens": 4096, "detailed_generation_tokens": 8192})
    assert chat_providers.ctc_provider(configured) == medium
    assert chat_service.output_token_budget("Explain", medium) == 4096
    with pytest.raises(ValueError):
        chat_providers.parse_provisioning({**imported_profile, "generation_tokens": 20000, "detailed_generation_tokens": 8192})
    monkeypatch.setenv("FWMIGRATE_AI_CTC_REASONING_EFFORT", "low")
    assert chat_providers.ctc_provider(legacy).reasoning_effort == "low"


def test_compact_context_and_explicit_policy_ids():
    from fwmigrate.web_support.chat_context import requested_policy_ids

    assert requested_policy_ids("Confirm policies 3 and 22") == {"3", "22"}
    rows = [{"policy_id": 300, "vdom": "root", "comment": "22"},
            {"policy_id": 22, "vdom": "root", "services": ["ALL"]},
            {"policy_id": 3, "vdom": "root", "services": ["IKE"]}]
    assert chat_service._rank_rows(rows, "policies", "Confirm policies 3 and 22") == rows[1:]
    preview = {"sections": {"policies": [{"policy_id": i, "name": f"policy-{i}", "comment": "x" * 400} for i in range(500)]}}
    summary = chat_service.build_config_summary(vendor="fortigate", filename="synthetic.conf",
                                               preview=preview, question="List policies", context_chars=8000)
    assert len(summary) <= 8000
    assert "omitted" in summary


def test_working_context_preserves_earlier_user_topology_only():
    from fwmigrate.web_support.chat_context import earlier_user_context, retain_user_context

    fact = "The core switch owns 192.0.2.5"
    working = retain_user_context([], fact)
    recent = [{"role": "user", "content": "Explain NAT-T"}, {"role": "assistant", "content": "Unverified model claim"}]
    assert fact in earlier_user_context(working, recent)
    assert "Unverified model claim" not in earlier_user_context(working, recent)
    assert earlier_user_context(working, [{"role": "user", "content": fact}]) == ""
    assert fact in chat_service.retrieval_question("Can both VIPs reach it?", recent, working)


def test_reverse_vip_lookup_by_explicit_policy_ids():
    from fwmigrate.web_support.chat_analysis import matched_vip_rows

    rows = [{"name": "unrelated", "vip_policy_ids": [300]},
            {"name": "vip-a", "vip_policy_ids": [3]},
            {"name": "vip-b", "vip_policy_ids": [22]}]
    assert matched_vip_rows(rows, "Confirm policies 3 and 22") == rows[1:]


def test_report_context_intent_routing():
    from fwmigrate.web_support.chat_context import context_route, report_context_budget

    scenario = ("Router A performs DNAT to 192.0.2.5. Router B owns 192.0.2.5. "
                "Firewall C is behind Router B. Assuming ordinary forwarding, who receives the packet?")
    assert context_route(scenario) == "general"
    assert context_route("What is DNAT?") == "general"
    assert context_route("Explain policy 3") == "focused"
    assert context_route("Can both VIPs reach it?") == "focused"
    assert context_route("Conduct a comprehensive assessment of the uploaded configuration") == "comprehensive"
    assert context_route("Router A and Router B: assuming normal routing, compare with the actual configuration") == "focused"
    assert report_context_budget(scenario, "general", 20000, False) == 0
    assert report_context_budget("Explain policy 3", "focused", 20000, False) == 8000
    assert report_context_budget("Explain policy 3", "focused", 20000, True) == 20000
    assert report_context_budget("Comprehensive assessment", "comprehensive", 30000, False) == 50000


def test_report_hypothetical_omits_source_and_prior_history(provisioned, monkeypatch):
    from fwmigrate.application.source.preview import SourcePreviewService

    chat_service.chat_store.clear_all()
    prompts = []
    monkeypatch.setattr(chat_providers, "call_ctc", lambda **kwargs: prompts.append(kwargs) or "OK")
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    client = app.test_client()
    assert client.post("/api/chat/settings", base_url=LOCAL, json={"api_key": "synthetic-token"}).status_code == 200
    upload = client.post("/api/preview", base_url=LOCAL, data={
        "file": (io.BytesIO(b"config system global\n    set hostname FG-PRIVATE-SYNTHETIC\nend\n"), "private.conf"),
        "source_vendor": "fortigate", "defer_details": "true",
    }).get_json()
    payload = {"vendor": "fortigate", "filename": "private.conf",
               "source_digest": upload["source_digest"], "evidence_id": upload.get("evidence_id")}
    first = client.post("/api/chat", base_url=LOCAL, json={**payload, "question": "Summarize routing"}).get_json()
    assert first["ok"] and first["timing"]["context_route"] == "focused"

    def unexpected(*args, **kwargs):
        raise AssertionError("General question must not build a report")

    with monkeypatch.context() as patch:
        patch.setattr(SourcePreviewService, "build_preview", unexpected)
        scenario = ("Router A performs DNAT to 192.0.2.5. Router B owns 192.0.2.5. "
                    "Firewall C is behind Router B. Assuming ordinary forwarding, who receives the packet?")
        result = client.post("/api/chat", base_url=LOCAL, json={**payload, "question": scenario}).get_json()
        assert result["ok"] and result["timing"]["context_route"] == "general"
        assert result["timing"]["context_chars"] == 0
        messages = prompts[-1]["messages"]
        assert len(messages) == 2
        assert "FG-PRIVATE-SYNTHETIC" not in messages[0]["content"]
        assert "private.conf" not in messages[0]["content"]
        assert scenario == messages[-1]["content"]
        outsider = app.test_client()
        assert outsider.post("/api/chat", base_url=LOCAL, json={**payload, "question": scenario}).status_code == 410
    third = client.post("/api/chat", base_url=LOCAL, json={**payload, "question": "Summarize routing"}).get_json()
    assert third["ok"] and third["timing"]["context_route"] == "focused"
    assert all("192.0.2.5" not in message["content"] for message in prompts[-1]["messages"])
    chat_service.chat_store.clear_all()


def test_vip_relationships_preserve_ownership_provenance_and_scope():
    from fwmigrate.web_support.chat_analysis import vip_relationship_evidence

    vip = {"name": "synthetic-vip", "vdom": "edge", "extip": "198.51.100.5",
           "mappedip": ["192.0.2.5"], "portforward": "disable", "vip_policy_ids": [3, 22]}
    evidence = vip_relationship_evidence([vip], "Given that 192.0.2.5 is the distribution switch port-channel IP, can SSH reach it?")
    assert evidence[0]["provenance"] == "parsed configuration"
    assert evidence[0]["vdom"] == "edge" and evidence[0]["vip_policy_ids"] == [3, 22]
    assert evidence[1]["destination"] == "192.0.2.5"
    assert "unverified user statements" in evidence[1]["provenance"]
    assert "ordinary delivery is local" in evidence[1]["conditional_delivery"]
    assert len(vip_relationship_evidence([vip], "The route uses 192.0.2.5 as next hop")) == 1
    assert len(vip_relationship_evidence([vip], "Router B owns 192.0.2.50")) == 1


def test_entity_ip_match_ignores_sentence_punctuation():
    from fwmigrate.web_support.chat_analysis import entity_pattern

    pattern = entity_pattern("The mapped address is 192.0.2.5.")
    assert pattern.search("192.0.2.5")
    assert not pattern.search("192.0.2.50")
