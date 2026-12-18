"""Tests for native Windows download helper, auto-updater endpoints, and AI chatbox API."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from fwmigrate.web import create_app
from fwmigrate.web_support import chat_service, desktop_downloads, update_service


def test_unique_export_path_avoids_collisions(tmp_path: Path):
    first = desktop_downloads.unique_export_path(tmp_path, "edge_report", ".xlsx")
    assert first == tmp_path / "edge_report.xlsx"
    first.write_bytes(b"1")
    second = desktop_downloads.unique_export_path(tmp_path, "edge_report", ".xlsx")
    assert second == tmp_path / "edge_report-1.xlsx"
    second.write_bytes(b"2")
    third = desktop_downloads.unique_export_path(tmp_path, "edge_report", ".xlsx")
    assert third == tmp_path / "edge_report-2.xlsx"


def test_desktop_api_download_file_saves_directly_without_dialog(tmp_path: Path, monkeypatch):
    scripts_dir = Path(__file__).resolve().parents[2] / "scripts"
    if str(scripts_dir) not in sys.path:
        sys.path.insert(0, str(scripts_dir))
    import desktop_launcher

    monkeypatch.setattr(desktop_downloads, "get_downloads_dir", lambda: tmp_path)

    class NeverDialogWindow:
        def create_file_dialog(self, *_args, **_kwargs):
            raise AssertionError("Manual Save dialog must not be opened by download_file")

    api = desktop_launcher.DesktopApi()
    api.attach_window(NeverDialogWindow())
    payload = base64.b64encode(b"PK\x03\x04workbook").decode("ascii")

    res1 = api.download_file("edge-fortigate-report.xlsx", payload)
    res2 = api.download_file("edge-fortigate-report.xlsx", payload)
    assert res1["saved"] is True
    assert res1["filename"] == "edge-fortigate-report.xlsx"
    assert Path(str(res1["path"])).read_bytes() == b"PK\x03\x04workbook"
    assert res2["filename"] == "edge-fortigate-report-1.xlsx"
    assert Path(str(res2["path"])).exists()


def test_update_endpoints_enforce_cloud_guard_and_parse_release(tmp_path: Path, monkeypatch):
    public_client = create_app({"TESTING": True, "WEB_MODE": "public"}).test_client()
    cloud_check = public_client.get("/api/update/check")
    assert cloud_check.status_code == 200
    assert cloud_check.get_json()["mode"] == "cloud"
    assert cloud_check.get_json()["update_available"] is False
    assert public_client.post("/api/update/install").status_code == 403

    release_json = {
        "tag_name": "v9.9.9",
        "html_url": "https://github.com/chaziyu/firewall-migration-tool/releases/tag/v9.9.9",
        "body": "Bug fixes and improvements",
        "assets": [
            {
                "name": "FirewallMigrationTool-Setup-9.9.9.exe",
                "browser_download_url": "https://github.com/chaziyu/firewall-migration-tool/releases/download/v9.9.9/FirewallMigrationTool-Setup-9.9.9.exe",
                "size": 4096,
            },
            {
                "name": "SHA256SUMS.txt",
                "browser_download_url": "https://github.com/chaziyu/firewall-migration-tool/releases/download/v9.9.9/SHA256SUMS.txt",
            },
        ],
    }

    class FakeResp(io.BytesIO):
        def __init__(self, body: bytes, *, status=200, headers=None):
            super().__init__(body)
            self.status = status
            self.headers = headers or {}

        def getcode(self):
            return self.status

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    request_urls = []
    request_user_agents = []
    monkeypatch.setattr(
        update_service.urllib.request,
        "urlopen",
        lambda req, timeout=4.0: (
            request_urls.append(req.full_url)
            or request_user_agents.append(req.get_header("User-agent"))
            or FakeResp(json.dumps(release_json).encode("utf-8"))
        ),
    )
    monkeypatch.setattr(update_service, "is_frozen_desktop_exe", lambda: True)
    info = update_service.check_for_updates(is_loopback=True)
    assert info["mode"] == "desktop"
    assert info["update_available"] is True
    assert info["can_auto_install"] is True
    assert info["install_method"] == "installer"
    assert request_urls == [f"{update_service.WORKER_BASE}/latest"]
    assert request_user_agents == ["Mozilla/5.0"]
    expected_asset_base = f"{update_service.WORKER_BASE}/v9.9.9/"
    assert info["installer_asset"]["url"] == expected_asset_base + "FirewallMigrationTool-Setup-9.9.9.exe"
    assert info["sums_asset"]["url"] == expected_asset_base + "SHA256SUMS.txt"

    raw_exe = b"MZ" + (b"\x90" * 2048)
    digest = hashlib.sha256(raw_exe).hexdigest()
    assert update_service._verify_sha256(raw_exe, "FirewallMigrationTool-Setup-9.9.9.exe", f"{digest}  FirewallMigrationTool-Setup-9.9.9.exe\n")
    assert update_service._verify_sha256(raw_exe, "FirewallMigrationTool-Setup-9.9.9.exe", f"\ufeff{digest}  FirewallMigrationTool-Setup-9.9.9.exe\n")
    assert not update_service._verify_sha256(raw_exe, "FirewallMigrationTool-Setup-9.9.9.exe", f"{'0' * 64}  FirewallMigrationTool-Setup-9.9.9.exe\n")

    streamed = tmp_path / "installer.part"
    range_requests = []

    def ranged_response(req, timeout=120.0):
        range_requests.append(req)
        if req.get_method() == "HEAD":
            return FakeResp(b"", headers={"Content-Length": str(len(raw_exe)), "Accept-Ranges": "bytes"})
        start, end = map(int, req.get_header("Range").removeprefix("bytes=").split("-"))
        return FakeResp(
            raw_exe[start:end + 1],
            status=206,
            headers={"Content-Range": f"bytes {start}-{end}/{len(raw_exe)}"},
        )

    monkeypatch.setattr(update_service.urllib.request, "urlopen", ranged_response)
    size, streamed_digest, prefix = update_service._download_asset(
        expected_asset_base + "FirewallMigrationTool-Setup-9.9.9.exe", streamed, workers=4,
    )
    assert (size, streamed_digest, prefix) == (len(raw_exe), digest, b"MZ")
    assert streamed.read_bytes() == raw_exe
    assert sum(req.get_method() == "GET" for req in range_requests) == 4
    assert all(req.get_header("User-agent") == "Mozilla/5.0" for req in range_requests)
    assert update_service._verify_sha256_digest(
        streamed_digest, "FirewallMigrationTool-Setup-9.9.9.exe",
        f"{digest}  FirewallMigrationTool-Setup-9.9.9.exe\n",
    )

    fallback = tmp_path / "installer-fallback.part"
    fallback_methods = []

    def no_length_response(req, timeout=120.0):
        fallback_methods.append(req.get_method())
        return FakeResp(b"" if req.get_method() == "HEAD" else raw_exe, headers={"Accept-Ranges": "bytes"})

    monkeypatch.setattr(update_service.urllib.request, "urlopen", no_length_response)
    assert update_service._download_asset(
        expected_asset_base + "FirewallMigrationTool-Setup-9.9.9.exe", fallback,
    ) == (len(raw_exe), digest, b"MZ")
    assert fallback.read_bytes() == raw_exe
    assert fallback_methods == ["HEAD", "GET"]
    with pytest.raises(ValueError, match="untrusted host"):
        update_service._download_bytes(
            "https://github.com/chaziyu/firewall-migration-tool/releases/download/v9.9.9/SHA256SUMS.txt",
        )

    no_sums_release = {
        **release_json,
        "assets": [a for a in release_json["assets"] if a["name"] != "SHA256SUMS.txt"],
    }
    monkeypatch.setattr(
        update_service.urllib.request,
        "urlopen",
        lambda req, timeout=4.0: FakeResp(json.dumps(no_sums_release).encode("utf-8")),
    )
    no_sums_info = update_service.check_for_updates(is_loopback=True)
    assert no_sums_info["update_available"] is True
    assert no_sums_info["can_auto_install"] is False
    assert no_sums_info["install_method"] is None

    local_client = create_app({"TESTING": True, "WEB_MODE": "local"}).test_client()
    monkeypatch.setattr(update_service, "is_frozen_desktop_exe", lambda: False)
    monkeypatch.setattr(update_service, "is_local_git_checkout", lambda: True)
    monkeypatch.setattr(
        update_service.subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(returncode=0, stdout="Already up to date.\n", stderr=""),
    )
    res = local_client.post("/api/update/install", base_url="http://127.0.0.1:5000")
    assert res.status_code == 200
    assert res.get_json()["method"] == "git_pull"


def test_update_shutdown_gate_blocks_and_resumes_loopback_api_work():
    client = create_app({"TESTING": True, "WEB_MODE": "local"}).test_client()
    base_url = "http://127.0.0.1:5000"

    prepared = client.post("/api/update/prepare-shutdown", base_url=base_url)
    assert prepared.status_code == 200
    assert prepared.get_json() == {"success": True, "drained": True}

    blocked = client.get("/api/chat", base_url=base_url)
    assert blocked.status_code == 503
    assert blocked.get_json()["error_code"] == "server_shutting_down"

    resumed = client.post("/api/update/cancel-shutdown", base_url=base_url)
    assert resumed.status_code == 200
    assert client.get("/api/chat", base_url=base_url).status_code == 200


def test_chat_endpoints_key_isolation_summary_and_history(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "AIzaENV_KEY_LOCAL_ONLY_123456")

    public_client = create_app({"TESTING": True, "WEB_MODE": "public"}).test_client()
    state_pub = public_client.get("/api/chat").get_json()
    assert state_pub["key_status"]["configured"] is False

    local_client = create_app({"TESTING": True, "WEB_MODE": "local"}).test_client()
    state_loc = local_client.get("/api/chat", base_url="http://127.0.0.1:5000").get_json()
    assert state_loc["key_status"]["configured"] is True
    assert state_loc["key_status"]["source"] == "local-env"

    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    set_res = public_client.post("/api/chat/key", json={"api_key": "AIzaSessionKey_999999"})
    assert set_res.status_code == 200
    assert set_res.get_json()["key_status"]["configured"] is True
    assert set_res.get_json()["key_status"]["source"] == "session"

    monkeypatch.setattr(chat_service, "_call_gemini", lambda **_kwargs: "**ALLOW** via `port1`.")
    ask_res = public_client.post(
        "/api/chat",
        json={
            "question": "Which policy matches?",
            "vendor": "palo_alto",
            "filename": "fortigate.conf",
            "source_text": "config firewall policy\n  edit 1\n  next\nend\n",
            "preview": {
                "summary": {"hostname": "fg-branch", "objects": {"policies": 1}},
                "sections": {"policies": [{"policy_id": 1, "srcintf": ["port1"], "action": "accept"}]},
            },
        },
    )
    assert ask_res.status_code == 200
    data = ask_res.get_json()
    assert data["ok"] is True
    assert data["reply"] == "**ALLOW** via `port1`."
    assert len(data["history"]) == 2
    assert "Looks like fortigate" in (data["vendor_mismatch"] or "").replace("looks like fortigate", "Looks like fortigate")

    del_res = public_client.delete("/api/chat")
    assert del_res.status_code == 200
    assert public_client.get("/api/chat").get_json()["history"] == []


def test_chat_session_store_ttl_and_clear_all(monkeypatch):
    assert chat_service.SESSION_TTL_SECONDS == 1800

    now = [1000.0]
    monkeypatch.setattr(chat_service.time, "time", lambda: now[0])

    store = chat_service.ChatSessionStore(ttl_seconds=chat_service.SESSION_TTL_SECONDS)
    sess, created = store.get_or_create(None)
    assert created is True
    assert store.get(sess.session_id) is sess

    now[0] += chat_service.SESSION_TTL_SECONDS + 1
    assert store.get(sess.session_id) is None

    sess2, _ = store.get_or_create(None)
    sess2.gemini_api_key = "synthetic-key"
    store.clear_all()
    assert store.get(sess2.session_id) is None


def test_update_install_requires_checksums_and_sanitizes_unexpected_errors(monkeypatch):
    local_client = create_app({"TESTING": True, "WEB_MODE": "local"}).test_client()
    monkeypatch.setattr(update_service, "is_frozen_desktop_exe", lambda: True)
    monkeypatch.setattr(
        update_service,
        "check_for_updates",
        lambda timeout=8.0, is_loopback=True: {
            "checked": True,
            "update_available": True,
            "latest_version": "9.9.9",
            "installer_asset": {
                "name": "FirewallMigrationTool-Setup-9.9.9.exe",
                "url": "https://github.com/chaziyu/firewall-migration-tool/releases/download/v9.9.9/FirewallMigrationTool-Setup-9.9.9.exe",
            },
            "sums_asset": None,
        },
    )
    download_calls = []

    def fake_download(url, timeout=120.0):
        download_calls.append(url)
        return b"MZ" + b"\x90" * 2048

    monkeypatch.setattr(update_service, "_download_bytes", fake_download)

    missing_sums = local_client.post("/api/update/install", base_url="http://127.0.0.1:5000")
    assert missing_sums.status_code == 400
    assert "SHA256SUMS.txt" in missing_sums.get_json()["error"]
    assert download_calls == []

    monkeypatch.setattr(
        update_service,
        "check_for_updates",
        lambda **_kw: (_ for _ in ()).throw(OSError("C:\\secret\\internal\\path")),
    )
    unexpected = local_client.post("/api/update/install", base_url="http://127.0.0.1:5000")
    assert unexpected.status_code == 500
    assert unexpected.get_json()["error"] == "Update installation failed."
    assert "secret" not in unexpected.get_json()["error"]


def test_installer_update_restarts_native_launcher(tmp_path, monkeypatch):
    launcher = tmp_path / "FirewallMigrationTool.exe"
    launcher.touch()
    backend = tmp_path / "backend" / "fwmigrate-server.exe"
    installer = "FirewallMigrationTool-Setup-9.9.9.exe"
    payload = b"MZ" + b"\x00" * 2048
    digest = hashlib.sha256(payload).hexdigest()

    def download_asset(_url, path):
        path.write_bytes(payload)
        return len(payload), digest, payload[:2]

    commands = []
    monkeypatch.setattr(update_service.sys, "executable", str(backend))
    monkeypatch.setattr(update_service.tempfile, "gettempdir", lambda: str(tmp_path))
    monkeypatch.setattr(update_service, "is_frozen_desktop_exe", lambda: True)
    monkeypatch.setattr(update_service, "check_for_updates", lambda **_kw: {
        "checked": True,
        "update_available": True,
        "latest_version": "9.9.9",
        "installer_asset": {"name": installer, "url": "installer"},
        "sums_asset": {"url": "checksums"},
    })
    monkeypatch.setattr(update_service, "_download_bytes", lambda *_args, **_kw: f"{digest}  {installer}\n".encode())
    monkeypatch.setattr(update_service, "_download_asset", download_asset)
    monkeypatch.setattr(update_service, "_verify_authenticode_if_required", lambda _path: None)
    monkeypatch.setattr(update_service.subprocess, "CREATE_BREAKAWAY_FROM_JOB", 0x01000000, raising=False)
    monkeypatch.setattr(update_service.subprocess, "Popen", lambda args, **kw: commands.append((args, kw)))
    monkeypatch.setattr(update_service.threading.Timer, "start", lambda _timer: None)

    assert update_service.download_and_trigger_install()["ok"] is True
    args, options = commands[0]
    assert options["creationflags"] & update_service.subprocess.CREATE_BREAKAWAY_FROM_JOB
    script = Path(args[-1]).read_bytes()
    assert b'/LOG="' in script
    assert script.endswith(f'if errorlevel 1 exit /b 1\r\nstart "" "{launcher}"\r\n'.encode())
    assert str(backend).encode() not in script


@pytest.mark.parametrize(
    "staged_change", [None, "tampered", "forged_digest", "missing", "invalid_record", "older_version"],
)
def test_native_installer_update_stages_and_safely_resumes_after_reopen(tmp_path, monkeypatch, staged_change):
    installer = "FirewallMigrationTool-Setup-9.9.9.exe"
    payload = b"MZ" + b"\x00" * 2048
    digest = hashlib.sha256(payload).hexdigest()
    monkeypatch.setenv("FWMIGRATE_NATIVE_UPDATE_STAGING", "1")
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setattr(update_service, "is_frozen_desktop_exe", lambda: True)
    monkeypatch.setattr(update_service, "check_for_updates", lambda **_kw: {
        "checked": True,
        "update_available": True,
        "latest_version": "9.9.9",
        "installer_asset": {"name": installer, "url": "https://example.invalid/installer"},
        "sums_asset": {"url": "https://example.invalid/checksums"},
    })
    monkeypatch.setattr(update_service, "_download_bytes", lambda *_args, **_kw: f"{digest}  {installer}\n".encode())
    downloads = []

    def download_asset(_url, path):
        downloads.append(path)
        return path.write_bytes(payload), digest, payload[:2]

    monkeypatch.setattr(update_service, "_download_asset", download_asset)
    monkeypatch.setattr(update_service, "_verify_authenticode_if_required", lambda _path: None)
    monkeypatch.setattr(update_service.subprocess, "Popen", lambda *_args, **_kwargs: pytest.fail("staging must not launch setup"))
    monkeypatch.setattr(update_service.threading.Timer, "start", lambda *_args: pytest.fail("staging must not exit the backend"))

    result = update_service.download_and_trigger_install()
    assert result["staged"] is True
    attempt = tmp_path / "FirewallMigrationTool" / "updates" / result["attempt_id"]
    record = json.loads((attempt / "handoff.json").read_text(encoding="utf-8"))
    assert record == {
        "schema_version": 1,
        "attempt_id": result["attempt_id"],
        "target_version": "9.9.9",
        "installer_basename": installer,
        "sha256": digest,
    }
    assert (attempt / installer).read_bytes() == payload

    if staged_change in {"tampered", "forged_digest"}:
        tampered = payload + b"tampered"
        (attempt / installer).write_bytes(tampered)
        if staged_change == "forged_digest":
            record["sha256"] = hashlib.sha256(tampered).hexdigest()
            (attempt / "handoff.json").write_text(json.dumps(record), encoding="utf-8")
    elif staged_change == "missing":
        (attempt / installer).unlink()
    elif staged_change == "invalid_record":
        (attempt / "handoff.json").write_text("{", encoding="utf-8")
    elif staged_change == "older_version":
        record["target_version"] = "9.9.8"
        (attempt / "handoff.json").write_text(json.dumps(record), encoding="utf-8")

    local_client = create_app({"TESTING": True, "WEB_MODE": "local"}).test_client()
    retry = local_client.post("/api/update/install", base_url="http://127.0.0.1:5000")
    assert retry.status_code == 200
    resumed = retry.get_json()
    assert resumed["staged"] is True
    assert (resumed["attempt_id"] == result["attempt_id"]) == (staged_change is None)
    assert len(downloads) == (1 if staged_change is None else 2)
    assert not (attempt.parent / ".staging-lock").exists()


def test_gemini_rest_uses_header_key_not_query_param(monkeypatch):
    captured = {}

    class FakeResp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    def fake_urlopen(req, timeout=45.0):
        captured["url"] = req.full_url
        captured["headers"] = {k.lower(): v for k, v in req.header_items()}
        return FakeResp(json.dumps({"candidates": [{"content": {"parts": [{"text": "ok"}]}}]}).encode("utf-8"))

    monkeypatch.setattr(chat_service.urllib.request, "urlopen", fake_urlopen)
    reply = chat_service._call_gemini_rest(
        api_key="AIzaHeaderOnlyTestKey",
        system_prompt="sys",
        contents=[{"role": "user", "parts": [{"text": "hi"}]}],
    )
    assert reply == "ok"
    assert "key=" not in captured["url"]
    assert captured["headers"].get("x-goog-api-key") == "AIzaHeaderOnlyTestKey"


def test_desktop_api_rejects_oversized_payloads(tmp_path: Path, monkeypatch):
    scripts_dir = Path(__file__).resolve().parents[2] / "scripts"
    if str(scripts_dir) not in sys.path:
        sys.path.insert(0, str(scripts_dir))
    import desktop_launcher

    monkeypatch.setattr(desktop_launcher, "MAX_DESKTOP_SAVE_BYTES", 16)
    api = desktop_launcher.DesktopApi()
    res = api.download_file("big.xlsx", base64.b64encode(b"x" * 64).decode("ascii"))
    assert res["saved"] is False
    assert "size limit" in str(res["error"]).lower()



def test_update_dns_failure_is_sanitized_and_retryable(monkeypatch, caplog):
    import socket

    monkeypatch.setattr(update_service, "APP_VERSION", "1.0.0")

    def fail(*_args, **_kwargs):
        raise update_service.urllib.error.URLError(socket.gaierror(11001, "getaddrinfo failed"))

    monkeypatch.setattr(update_service.urllib.request, "urlopen", fail)
    result = update_service.check_for_updates(is_loopback=True)
    assert result["checked"] is False
    assert result["error_code"] == "network_unavailable"
    assert result["error"] == "Unable to reach update server. Try again."
    assert "11001" in caplog.text
