"""Targeted regression tests for LAN hosting mode, Waitress runtime, and isolation."""

from __future__ import annotations

import base64
import errno
import io
import threading
import zipfile

import click
import pytest
from click.testing import CliRunner

from fwmigrate.main import cli
from fwmigrate.web import create_app
from fwmigrate.web_support.lan_server import (
    build_lan_app_config,
    resolve_waitress_max_request_body_size,
    run_waitress_server,
)


def _basic_auth(username: str, password: str) -> dict[str, str]:
    token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    return {"Authorization": f"Basic {token}"}


def _make_tsf_zip_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("opt/pancfg/running-config.xml", "<config></config>\n")
    return buf.getvalue()


def test_lan_mode_starts_without_password(monkeypatch):
    monkeypatch.delenv("FWMIGRATE_WEB_PASSWORD", raising=False)
    monkeypatch.setenv("FWMIGRATE_REQUIRE_WEB_AUTH", "1")
    captured = {}

    def fake_run(app, **kwargs):
        captured.update(kwargs)
        kwargs["on_bound"](52341)
        assert app.test_client().get(
            "/api/vendors", base_url="http://192.168.56.10:5000"
        ).status_code == 200

    monkeypatch.setattr("fwmigrate.web_support.lan_server.run_waitress_server", fake_run)
    result = CliRunner().invoke(cli, ["serve", "--lan", "--host", "192.168.56.10"])
    assert result.exit_code == 0, result.output
    assert captured["host"] == "192.168.56.10"
    assert captured["port"] == 0
    assert "http://192.168.56.10:52341" in result.output
    assert "Hostname URL" not in result.output
    assert "Authentication : Disabled" in result.output


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "8.8.8.8", "169.254.1.2", "224.0.0.1"])
def test_lan_mode_rejects_unsafe_bind_addresses(host):
    with pytest.raises(click.ClickException, match="private IPv4"):
        build_lan_app_config(host=host, lan_mode=True)


def test_regular_public_authentication_still_fails_closed(monkeypatch):
    monkeypatch.setenv("FWMIGRATE_REQUIRE_WEB_AUTH", "1")
    monkeypatch.delenv("FWMIGRATE_WEB_PASSWORD", raising=False)
    with pytest.raises(RuntimeError, match="FWMIGRATE_WEB_PASSWORD"):
        create_app({"WEB_MODE": "public"})

    monkeypatch.setenv("FWMIGRATE_WEB_USERNAME", "analyst")
    monkeypatch.setenv("FWMIGRATE_WEB_PASSWORD", "public-test-secret")
    app = create_app({"WEB_MODE": "public", "TESTING": True})
    client = app.test_client()
    assert client.get("/api/vendors").status_code == 401
    assert client.get("/api/vendors", headers=_basic_auth("analyst", "public-test-secret")).status_code == 200


def test_lan_mode_rejects_loopback_host():
    result = CliRunner().invoke(cli, ["serve", "--lan", "--host", "127.0.0.1"])
    assert result.exit_code != 0
    assert "non-loopback" in result.output


def test_lan_mode_config_banner_and_waitress_invocation(monkeypatch):
    monkeypatch.setenv("FWMIGRATE_WEB_PASSWORD", "test-lan-secret")
    monkeypatch.setenv("FWMIGRATE_WEB_USERNAME", "engineer")
    captured: dict[str, object] = {}

    def fake_run_waitress(app, *, host, port, threads=4, on_bound=None, open_browser=False):
        if on_bound:
            on_bound(port)
        captured["open_browser"] = open_browser
        captured["app_config"] = dict(app.config)
        captured["host"] = host
        captured["port"] = port
        captured["threads"] = threads

    monkeypatch.setattr("fwmigrate.web_support.lan_server.run_waitress_server", fake_run_waitress)
    result = CliRunner().invoke(
        cli,
        [
            "serve",
            "--lan",
            "--host",
            "192.168.56.10",
            "--port",
            "5050",
            "--interface-name",
            "Ethernet",
            "--dns-hostname",
            "fw.corp.local",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "Server : Waitress" in result.output
    assert "Interface : Ethernet" in result.output
    assert "Port : 5050" in result.output
    assert "http://192.168.56.10:5050" in result.output
    assert "http://fw.corp.local:5050" in result.output
    assert "Live Collection : Disabled" in result.output

    assert captured["host"] == "192.168.56.10"
    assert captured["port"] == 5050
    assert captured["threads"] == 4
    cfg = captured["app_config"]
    assert isinstance(cfg, dict)
    assert cfg["WEB_MODE"] == "public"
    assert cfg["REQUIRE_WEB_AUTH"] is False
    assert cfg["LAN_LAB_MODE"] is True
    assert cfg["TRUSTED_PROXY_FOR"] == 0
    assert cfg["TRUSTED_PROXY_PROTO"] == 0
    assert cfg["MAX_CONCURRENT_REQUESTS"] == 2
    assert cfg["MAX_CONCURRENT_EXPORTS"] == 1
    assert cfg["MAX_CONCURRENT_TSF_JOBS"] == 1
    assert cfg["ANALYSIS_CACHE_MAX_ENTRIES"] == 4
    assert cfg["ANALYSIS_CACHE_MAX_BYTES"] == 256 * 1024 * 1024
    assert cfg["ANALYSIS_CACHE_TTL_SECONDS"] == 1800
    assert "192.168.56.10" in cfg["ALLOWED_HOSTS"]
    assert "fw.corp.local" in cfg["ALLOWED_HOSTS"]


def test_lan_no_login_host_allowlist_and_live_collection_blocked(monkeypatch):
    monkeypatch.setenv("FWMIGRATE_WEB_USERNAME", "analyst")
    monkeypatch.setenv("FWMIGRATE_WEB_PASSWORD", "lan-pass-123")
    cfg = build_lan_app_config(host="192.168.56.10", lan_mode=True, dns_hostname="fw.corp.local")
    cfg["TESTING"] = True
    app = create_app(cfg)
    client = app.test_client()

    # Explicit lab mode does not register a Basic Auth challenge, even with
    # credentials inherited from a hosted deployment.
    unauth = client.get("/api/vendors", base_url="http://192.168.56.10:5050")
    assert unauth.status_code == 200
    assert "WWW-Authenticate" not in unauth.headers

    # Invalid Host header remains rejected.
    bad_host = client.get(
        "/api/vendors",
        base_url="http://attacker.example:5050",
    )
    assert bad_host.status_code == 400

    # Valid IP and DNS hostname are accepted.
    ok_ip = client.get(
        "/api/vendors",
        base_url="http://192.168.56.10:5050",
    )
    assert ok_ip.status_code == 200
    ok_dns = client.get(
        "/api/capabilities",
        base_url="http://fw.corp.local:5050",
    )
    assert ok_dns.status_code == 200
    assert ok_dns.json["live_device_access"] is False

    # Live collection and global session reset remain disabled even with spoofed proxy headers.
    for route in ("/api/collection/test", "/api/collection/collect", "/api/session/reset"):
        resp = client.post(
            route,
            base_url="http://192.168.56.10:5050",
            json={},
            headers={"X-Forwarded-For": "127.0.0.1"},
        )
        assert resp.status_code == 403


def test_tsf_session_ownership_and_concurrency_limit(monkeypatch, tmp_path):
    monkeypatch.setenv("FWMIGRATE_WEB_USERNAME", "analyst")
    monkeypatch.setenv("FWMIGRATE_WEB_PASSWORD", "lan-pass-123")
    cfg = build_lan_app_config(host="192.168.56.10", lan_mode=True)
    cfg["TESTING"] = True
    cfg["TSF_SESSIONS_DIR"] = str(tmp_path / "tsf_sessions")
    app = create_app(cfg)

    client_a = app.test_client()
    client_b = app.test_client()
    zip_bytes = _make_tsf_zip_bytes()

    # Block background extraction briefly so we can verify MAX_CONCURRENT_TSF_JOBS=1.
    gate = threading.Event()
    started = threading.Event()

    def slow_extract(*args, **kwargs):
        started.set()
        gate.wait(timeout=5)
        raise RuntimeError("synthetic-stop")

    monkeypatch.setattr("fwmigrate.tsf.extractor.validate_and_extract", slow_extract)

    resp_a = client_a.post(
        "/api/tsf/upload",
        base_url="http://192.168.56.10:5000",
        data={"file": (io.BytesIO(zip_bytes), "techsupport.zip")},
    )
    assert resp_a.status_code == 202
    job_id = resp_a.json["job_id"]
    assert started.wait(timeout=3)

    # Second concurrent TSF upload is rejected with 429 tsf_busy.
    resp_b = client_b.post(
        "/api/tsf/upload",
        base_url="http://192.168.56.10:5000",
        data={"file": (io.BytesIO(zip_bytes), "techsupport2.zip")},
    )
    assert resp_b.status_code == 429
    assert resp_b.json["error_code"] == "tsf_busy"

    # Client B cannot inspect Client A's TSF job.
    cross_prog = client_b.get(
        f"/api/tsf/progress/{job_id}",
        base_url="http://192.168.56.10:5000",
    )
    assert cross_prog.status_code == 403

    # Client A can inspect its own TSF job.
    own_prog = client_a.get(
        f"/api/tsf/progress/{job_id}",
        base_url="http://192.168.56.10:5000",
    )
    assert own_prog.status_code == 200

    gate.set()


def test_waitress_port_conflict_and_graceful_shutdown(monkeypatch):
    app = create_app({"TESTING": True, "WEB_MODE": "public"})

    def raise_in_use(*args, **kwargs):
        raise OSError(errno.EADDRINUSE, "Address already in use")

    monkeypatch.setattr("waitress.create_server", raise_in_use)
    with pytest.raises(click.ClickException, match="already in use"):
        run_waitress_server(app, host="192.168.56.10", port=5000, threads=4)

    events: list[str] = []

    class FakeDispatcher:
        def shutdown(self, timeout=5):
            events.append(f"dispatcher_shutdown:{timeout}")

    class FakeServer:
        task_dispatcher = FakeDispatcher()

        def run(self):
            events.append("run")
            raise KeyboardInterrupt

        def close(self):
            events.append("close")

    def fake_create_server(wsgi_app, **kwargs):
        events.append(f"threads={kwargs['threads']}")
        events.append(f"trusted_proxy={kwargs['trusted_proxy']}")
        events.append(f"max_body={kwargs['max_request_body_size']}")
        return FakeServer()

    app.extensions["tsf_cleanup_all"] = lambda: events.append("tsf_cleanup")
    monkeypatch.setattr("waitress.create_server", fake_create_server)

    run_waitress_server(app, host="192.168.56.10", port=5000, threads=4)
    assert "threads=4" in events
    assert "trusted_proxy=None" in events
    assert f"max_body={resolve_waitress_max_request_body_size(app)}" in events
    assert "run" in events
    assert "close" in events
    assert "dispatcher_shutdown:5" in events
    assert "tsf_cleanup" in events


def test_waitress_reports_assigned_port_and_opens_browser(monkeypatch):
    app = create_app({"TESTING": True, "WEB_MODE": "public"})
    events = []

    class FakeServer:
        effective_port = 54321
        task_dispatcher = None

        def run(self):
            events.append("run")
            raise KeyboardInterrupt

        def close(self):
            events.append("close")

    def fake_create_server(app, **kwargs):
        assert kwargs["port"] == 0
        return FakeServer()

    class FakeThread:
        def __init__(self, *, target, args, daemon):
            assert daemon is True
            self.args = args

        def start(self):
            events.append(self.args[0])

    monkeypatch.setattr("waitress.create_server", fake_create_server)
    monkeypatch.setattr("fwmigrate.web_support.lan_server.threading.Thread", FakeThread)
    run_waitress_server(app, host="192.168.56.10", port=0, open_browser=True,
                        on_bound=lambda port: events.append(port))
    assert events == [54321, "http://192.168.56.10:54321/", "run", "close"]


def test_lan_launcher_does_not_prompt_for_port_or_dns(monkeypatch):
    from scripts.web import launch_web

    monkeypatch.setattr(launch_web, "eligible_lan_addresses",
                        lambda: [{"ip": "192.168.56.10", "name": "Ethernet"}])

    def unexpected_prompt(*args):
        pytest.fail("Single-interface LAN launch should not prompt")

    monkeypatch.setattr("builtins.input", unexpected_prompt)
    assert launch_web.choose_lan() == ("192.168.56.10", "Ethernet")



def test_lan_ctc_launcher_context_keeps_public_restrictions(monkeypatch):
    captured = {}
    def fake_run(app, **kwargs):
        captured.update(app.config)
        kwargs["on_bound"](54321)
    monkeypatch.setattr("fwmigrate.web_support.lan_server.run_waitress_server", fake_run)
    token = "B" * 43
    result = CliRunner().invoke(cli, ["serve", "--lan", "--host", "192.168.56.10"],
                               obj={"lan_ctc_test_token": token, "lan_ctc_host_token": "H" * 43})
    assert result.exit_code == 0, result.output
    assert captured["WEB_MODE"] == "public"
    assert captured["LAN_LAB_MODE"] is True
    assert captured["LAN_CTC_TEST_MODE"] is True
    assert captured["LAN_CTC_TEST_TOKEN"] == token
    assert captured["LAN_CTC_HOST_TOKEN"] == "H" * 43
    assert captured["MAX_CONCURRENT_AI_REQUESTS"] == 3
    assert "#fw-lan-ctc=" + token in result.output
    assert "H" * 43 not in result.output


def test_lan_ctc_bat_enables_test_mode_without_arguments():
    from pathlib import Path

    root = Path(__file__).resolve().parents[2]
    launcher = root / "LAN Hosting CTC Test.bat"
    assert launcher.is_file()
    assert not (root / "LAN Hosting Web.bat").exists()
    contents = launcher.read_text(encoding="utf-8")
    assert r"scripts\web\launch_web.py lan --ctc-test" in contents
    assert "--fast" in contents and "--rebuild" in contents



def test_lan_ctc_ai_budget_does_not_consume_general_api_slots():
    from flask import request
    cfg = build_lan_app_config(host="192.168.56.10", lan_mode=True)
    app = create_app({"TESTING": True, **cfg, "LAN_CTC_TEST_MODE": True,
                      "LAN_CTC_TEST_TOKEN": "A" * 43, "LAN_CTC_HOST_TOKEN": "H" * 43,
                      "MAX_CONCURRENT_REQUESTS": 4, "MAX_CONCURRENT_AI_REQUESTS": 3})
    # Keep three request contexts alive to exercise admission and teardown without network calls.
    from contextlib import ExitStack
    from flask import g
    url = "http://192.168.56.10:5050"
    with ExitStack() as stack:
        for _ in range(3):
            stack.enter_context(app.app_context())
            stack.enter_context(app.test_request_context("/api/chat", method="POST", base_url=url,
                                                        headers={"X-FWMigrate-LAN-CTC": "A" * 43}))
            # Separate application context per request, as in real worker threads.
            assert request.path == "/api/chat"
            assert app.preprocess_request() is None
            assert g.api_processing_permit is not None
        with app.app_context(), app.test_request_context("/api/chat/test", method="POST", base_url=url,
                                      headers={"X-FWMigrate-LAN-CTC": "A" * 43}):
            response = app.preprocess_request()
            assert response.status_code == 429
        with app.app_context(), app.test_request_context("/api/preview", method="POST", base_url=url):
            assert app.preprocess_request() is None
