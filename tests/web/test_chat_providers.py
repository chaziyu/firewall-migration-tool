"""Tests for Google AI (Gemini) REST client, dynamic model discovery, and /api/chat routes."""

from __future__ import annotations

import io
import json
import urllib.error

import pytest

from fwmigrate.web import create_app
from fwmigrate.web_support import chat_providers, chat_service


def test_validate_api_key_accepts_and_rejects():
    assert chat_providers.validate_api_key("  AIzaSySyntheticKey123456  ") == "AIzaSySyntheticKey123456"
    for bad in (None, "", "short", "has space in key 123456", "key\nnewline1234567"):
        with pytest.raises(ValueError):
            chat_providers.validate_api_key(bad)


def test_fetch_models_filters_and_uses_header_key(monkeypatch):
    captured = {}

    class FakeResponse:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def read(self, _limit):
            return json.dumps({
                "models": [
                    {
                        "name": "models/gemini-4-helium",
                        "displayName": "Gemini 4 Helium",
                        "supportedGenerationMethods": ["generateContent"],
                    },
                    {
                        "name": "models/gemini-4-hydrogen",
                        "displayName": "Gemini 4 Hydrogen",
                        "supportedGenerationMethods": ["generateContent"],
                    },
                    {
                        "name": "models/gemini-flash-lite-latest",
                        "displayName": "Gemini Flash-Lite Latest",
                        "supportedGenerationMethods": ["generateContent"],
                    },
                    {
                        "name": "models/gemini-2.5-pro",
                        "displayName": "Gemini 2.5 Pro",
                        "supportedGenerationMethods": ["generateContent"],
                    },
                    {
                        "name": "models/text-embedding-004",
                        "displayName": "Text Embedding",
                        "supportedGenerationMethods": ["embedContent"],
                    },
                ]
            }).encode("utf-8")

    class FakeOpener:
        def open(self, req, timeout=None):
            captured["url"] = req.full_url
            captured["headers"] = {k.lower(): v for k, v in req.header_items()}
            return FakeResponse()

    monkeypatch.setattr(chat_providers.urllib.request, "build_opener", lambda *_args: FakeOpener())
    models = chat_providers.fetch_models(api_key="AIzaSySyntheticKey123456")
    assert "key=" not in captured["url"]
    assert captured["headers"]["x-goog-api-key"] == "AIzaSySyntheticKey123456"
    assert [m["id"] for m in models] == ["gemini-flash-lite-latest", "gemini-4-hydrogen", "gemini-4-helium"]


def test_call_google_ai_uses_openai_compat_endpoint(monkeypatch):
    captured = {}

    class FakeResponse:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def read(self, _limit):
            return json.dumps({
                "choices": [{"message": {"content": "OK"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 5, "completion_tokens": 1},
            }).encode("utf-8")

    class FakeOpener:
        def open(self, req, timeout=None):
            captured["url"] = req.full_url
            captured["headers"] = {k.lower(): v for k, v in req.header_items()}
            captured["body"] = json.loads(req.data.decode("utf-8"))
            return FakeResponse()

    monkeypatch.setattr(chat_providers.urllib.request, "build_opener", lambda *_args: FakeOpener())
    diagnostics = {}
    reply = chat_providers.call_google_ai(
        api_key="AIzaSySyntheticKey123456",
        model="gemini-2.5-flash",
        messages=[{"role": "user", "content": "Reply OK."}],
        max_tokens=16,
        diagnostics=diagnostics,
    )
    assert reply == "OK"
    assert captured["url"] == "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"
    assert captured["headers"]["authorization"] == "Bearer AIzaSySyntheticKey123456"
    assert captured["body"]["model"] == "gemini-2.5-flash"
    assert diagnostics["prompt_tokens"] == 5
    assert diagnostics["completion_tokens"] == 1


def test_provider_error_masks_upstream_body_and_secrets():
    exc = urllib.error.HTTPError(
        "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
        403,
        "Forbidden",
        None,
        io.BytesIO(b'{"error":"secret_key_leaked"}'),
    )
    msg = chat_providers.provider_error(exc)
    assert "403" in msg
    assert "secret_key_leaked" not in msg


def test_chat_routes_save_key_refresh_models_ask_and_remove(monkeypatch):
    chat_service.chat_store.clear_all()
    calls = []

    def fake_fetch(*, api_key, timeout=20.0):
        return [
            {"id": "gemini-flash-lite-latest", "label": "Gemini Flash-Lite Latest"},
            {"id": "gemini-4-hydrogen", "label": "Gemini 4 Hydrogen"},
            {"id": "gemini-4-helium", "label": "Gemini 4 Helium"},
        ]

    def fake_call(*, api_key, model, messages, max_tokens=4096, timeout=120.0, diagnostics=None):
        calls.append({"model": model})
        if diagnostics is not None:
            diagnostics.update(model=model, finish_reason="stop", prompt_tokens=10, completion_tokens=4)
        return "ALLOW via port1."

    monkeypatch.setattr(chat_providers, "fetch_models", fake_fetch)
    monkeypatch.setattr(chat_providers, "call_google_ai", fake_call)
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    client = app.test_client()
    base = "http://127.0.0.1:5000"

    assert client.get("/api/chat", base_url=base).get_json()["configured"] is False
    assert client.post("/api/chat/credentials", base_url=base, json={"api_key": "short"}).status_code == 400

    saved = client.post("/api/chat/credentials", base_url=base, json={"api_key": "AIzaSySyntheticKey123456"})
    assert saved.status_code == 200
    data = saved.get_json()
    assert data["ok"] is True
    assert data["configured"] is True
    assert data["provider"] == "google_ai"
    assert [m["id"] for m in data["models"]] == ["gemini-flash-lite-latest", "gemini-4-hydrogen", "gemini-4-helium"]
    assert "AIzaSySyntheticKey123456" not in json.dumps(data)

    switched = client.post("/api/chat/model", base_url=base, json={"model": "gemini-2.5-pro"})
    assert switched.status_code == 200
    assert switched.get_json()["model"] == "gemini-2.5-pro"

    asked = client.post(
        "/api/chat",
        base_url=base,
        json={
            "question": "Explain NAT evaluation",
            "vendor": "fortigate",
            "filename": "fw.conf",
            "workspace_mode": "general",
        },
    )
    assert asked.status_code == 200
    ask_data = asked.get_json()
    assert ask_data["ok"] is True
    assert ask_data["reply"] == "ALLOW via port1."
    assert calls[-1]["model"] == "gemini-2.5-pro"

    removed = client.delete("/api/chat/credentials", base_url=base)
    assert removed.status_code == 200
    assert removed.get_json()["configured"] is False
    chat_service.chat_store.clear_all()
