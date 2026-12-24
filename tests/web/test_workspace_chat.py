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

    monkeypatch.setattr(chat_service, "ask_gemini", fake_ask)
    app = create_app({"TESTING": True, "WEB_MODE": "public"})
    first, second = app.test_client(), app.test_client()
    first.get("/api/chat")
    second.get("/api/chat")

    def ask(mode, revision, fields=None, **extra):
        return first.post("/api/chat", json={
            "question": "Synthetic question", "workspace_mode": mode,
            "context_revision": revision, "context": fields or {}, **extra,
        })

    assert ask("general", "empty").status_code == 200
    assert calls[-1]["workspace_mode"] == "general"
    assert not calls[-1]["chat_history"] or calls[-1]["chat_history"][0]["content"] == "Synthetic question"
    assert len(first.get("/api/chat?scope=workspace&workspace_mode=general&context_revision=empty").json["history"]) == 2
    assert second.get("/api/chat?scope=workspace&workspace_mode=general&context_revision=empty").json["history"] == []
    assert first.get("/api/chat?scope=workspace&workspace_mode=sanitize&context_revision=r1").json["history"] == []
    assert ask("sanitize", "r1", {"secrets": 27}).status_code == 200
    assert "27" in calls[-1]["config_summary"]
    assert first.get("/api/chat?scope=workspace&workspace_mode=general&context_revision=empty").json["history"] == []
    assert first.get("/api/chat?scope=workspace&workspace_mode=sanitize&context_revision=r2").json["history"] == []
    assert ask("sanitize", "r2", {"secrets": 30}).status_code == 200
    assert len(first.get("/api/chat?scope=workspace&workspace_mode=sanitize&context_revision=r2").json["history"]) == 2
    count = len(calls)
    assert ask("sanitize", "r3", {"mapping": {"original": "secret"}}).status_code == 400
    assert ask("portable_cli", "r3", {"total_lines": 1}, source_text="raw secret").status_code == 400
    assert ask("invalid", "r3").status_code == 400
    assert len(calls) == count
    assert workspace_identity("general", "r1") != workspace_identity("sanitize", "r1")


def test_unauthorized_lan_workspace_request_cannot_invoke_provider(monkeypatch):
    def forbidden(**kwargs):
        pytest.fail("Unauthorized request invoked provider")

    monkeypatch.setattr(chat_service, "ask_ctc", forbidden)
    monkeypatch.setattr(chat_service, "ask_gemini", forbidden)
    app = create_app({"TESTING": True, "WEB_MODE": "public", "LAN_LAB_MODE": True,
                      "LAN_CTC_TEST_MODE": True, "LAN_CTC_TEST_TOKEN": "T" * 43,
                      "LAN_CTC_HOST_TOKEN": "H" * 43})
    response = app.test_client().post("/api/chat", json={
        "question": "test", "workspace_mode": "general", "context_revision": "empty", "context": {},
    })
    assert response.status_code == 403
