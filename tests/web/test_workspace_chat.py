"""Regression coverage for workspace-scoped metadata and provider isolation."""
import pytest

from fwmigrate.web import create_app
from fwmigrate.web_support import chat_service
from fwmigrate.web_support.workspace_chat import workspace_identity, workspace_summary


@pytest.mark.parametrize("mode,fields", [
    ("general", {}),
    ("collect", {"vendor": "cisco_ftd", "stage": "failed", "operation": "test"}),
    ("migration", {"vendor": "fortigate", "target_vendor": "palo_alto", "converted": 12}),
    ("sanitize", {"parser_valid": True, "secrets": 27}),
    ("portable_cli", {"total_lines": 75668, "guarded_secrets": 589}),
])
def test_workspace_metadata_is_bounded_and_prompt_is_advisory(mode, fields):
    summary = workspace_summary(mode, fields)
    assert summary
    prompt = chat_service.build_system_prompt(config_summary=summary, vendor="firewall",
                                               filename="workspace", workspace_mode=mode)
    assert "advisory guidance only" in prompt
    assert "WORKSPACE METADATA" in prompt
    assert "The user has loaded" not in prompt


@pytest.mark.parametrize("fields", [
    {"mapping": {"original": "secret"}},
    {"diff_lines": ["original password"]},
    {"sanitized_text": "configuration"},
    {"vendor": "arbitrary customer text"},
    {"secrets": "password"},
    {"secrets": True},
    {"secrets": -1},
])
def test_sanitizer_rejects_unapproved_fields(fields):
    with pytest.raises(ValueError):
        workspace_summary("sanitize", fields)


def test_workspace_history_is_scoped_to_mode_revision_and_session(monkeypatch):
    calls = []
    def fake_ask(**kwargs):
        calls.append(kwargs)
        return True, "synthetic reply"

    monkeypatch.setenv("FWMIGRATE_AI_CTC_ENABLED", "1")
    monkeypatch.setenv("FWMIGRATE_AI_CTC_BASE_URL", "https://inference.example.invalid/api")
    monkeypatch.setenv("FWMIGRATE_AI_CTC_MODEL", "synthetic")
    monkeypatch.setenv("FWMIGRATE_AI_CTC_ALLOW_HTTP", "0")
    monkeypatch.setattr(chat_service, "ask_ctc", fake_ask)
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    local = "http://127.0.0.1:5000"
    first, second = app.test_client(), app.test_client()
    assert first.post("/api/chat/settings", base_url=local, json={"api_key": "synthetic-token"}).status_code == 200
    second.get("/api/chat", base_url=local)

    def ask(mode, revision, fields=None, **extra):
        return first.post("/api/chat", base_url=local, json={
            "question": "Synthetic question", "workspace_mode": mode,
            "context_revision": revision, "context": fields or {}, **extra,
        })

    assert ask("general", "empty").status_code == 200
    assert calls[-1]["workspace_mode"] == "general"
    assert not calls[-1]["chat_history"] or calls[-1]["chat_history"][0]["content"] == "Synthetic question"
    assert len(first.get("/api/chat?scope=workspace&workspace_mode=general&context_revision=empty", base_url=local).json["history"]) == 2
    assert second.get("/api/chat?scope=workspace&workspace_mode=general&context_revision=empty", base_url=local).json["history"] == []
    assert first.get("/api/chat?scope=workspace&workspace_mode=sanitize&context_revision=r1", base_url=local).json["history"] == []
    assert ask("sanitize", "r1", {"secrets": 27}).status_code == 200
    assert "27" in calls[-1]["config_summary"]
    assert first.get("/api/chat?scope=workspace&workspace_mode=general&context_revision=empty", base_url=local).json["history"] == []
    assert first.get("/api/chat?scope=workspace&workspace_mode=sanitize&context_revision=r2", base_url=local).json["history"] == []
    assert ask("sanitize", "r2", {"secrets": 30}).status_code == 200
    assert len(first.get("/api/chat?scope=workspace&workspace_mode=sanitize&context_revision=r2", base_url=local).json["history"]) == 2
    count = len(calls)
    assert ask("sanitize", "r3", {"mapping": {"original": "secret"}}).status_code == 400
    assert ask("portable_cli", "r3", {"total_lines": 1}, source_text="raw secret").status_code == 400
    assert ask("invalid", "r3").status_code == 400
    assert len(calls) == count
    assert workspace_identity("general", "r1") != workspace_identity("sanitize", "r1")
