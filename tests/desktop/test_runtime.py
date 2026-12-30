from __future__ import annotations

from pathlib import Path
import http.client
import subprocess
import sys
import threading

import pytest

from scripts import desktop_server
from scripts.desktop_runtime.environment import _resolve_frontend_dist
from scripts.desktop_runtime.middleware import _LazyFlaskWSGI
from scripts.desktop_runtime.preferences import (
    _load_last_save_dir, _load_last_upload_dir, _save_last_save_dir, _save_last_upload_dir,
)
from scripts.desktop_runtime.startup import _wait_for_frontend_index, start_flask_boot_thread


def test_desktop_server_closes_on_shutdown(monkeypatch, tmp_path) -> None:
    events = []

    class Server:
        server_port = 12345

        def serve_forever(self):
            return None

        def shutdown(self):
            events.append("shutdown")

        def server_close(self):
            events.append("close")

    monkeypatch.setattr(desktop_server, "_configure_environment", lambda: None)
    monkeypatch.setattr(desktop_server, "_bind_local_server", lambda *_args: Server())
    monkeypatch.setattr(desktop_server, "start_flask_boot_thread", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(desktop_server.signal, "signal", lambda *_args: None)
    monkeypatch.setattr(desktop_server.sys, "stdin", None)
    monkeypatch.setenv("FWMIGRATE_FRONTEND_DIST_DIR", str(tmp_path))
    monkeypatch.delenv("FWMIGRATE_DESKTOP_TOKEN", raising=False)
    monkeypatch.delenv("FWMIGRATE_DESKTOP_ACTIVITY", raising=False)
    assert desktop_server.main(["--browser-mode"]) == 0
    assert events == ["shutdown", "close"]


def _ok_application(_environ, start_response):
    body = b"ok"
    start_response("200 OK", [("Content-Type", "text/plain"), ("Content-Length", str(len(body)))])
    return [body]


def test_waitress_server_uses_loopback_ephemeral_port_and_reuses_connection(monkeypatch) -> None:
    monkeypatch.setenv("FWMIGRATE_DESKTOP_HTTP_SERVER", "waitress")
    monkeypatch.setenv("FWMIGRATE_DESKTOP_HTTP_THREADS", "2")
    server = desktop_server._bind_local_server(_ok_application, 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        assert 0 < server.server_port < 65536
        adjustments = server._server.adj
        assert adjustments.host == "127.0.0.1"
        assert adjustments.threads == 2
        assert adjustments.connection_limit == 64
        assert adjustments.channel_timeout == 60
        from fwmigrate.collection.cisco_ftd.fmc.backup.archive import BackupLimits

        assert adjustments.max_request_body_size == max(
            desktop_server._waitress_max_request_body_size(), BackupLimits().archive_bytes
        )
        assert adjustments.trusted_proxy is None
        assert adjustments.expose_tracebacks is False
        assert adjustments.channel_request_lookahead == 0

        connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
        try:
            connection.request("GET", "/")
            first = connection.getresponse()
            assert first.version == 11
            assert first.status == 200
            assert first.read() == b"ok"
            accepted_socket = connection.sock

            connection.request("GET", "/")
            second = connection.getresponse()
            assert second.version == 11
            assert second.status == 200
            assert second.read() == b"ok"
            assert connection.sock is accepted_socket
        finally:
            connection.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=6)

    assert not thread.is_alive()


def test_waitress_request_body_limit_matches_local_flask_limit(monkeypatch) -> None:
    from fwmigrate.collection.snapshot import MAX_BYTES
    from fwmigrate.web import create_app

    monkeypatch.setenv("FWMIGRATE_MAX_UPLOAD_MB", "40")
    monkeypatch.setenv("FWMIGRATE_WEB_MODE", "local")
    app = create_app({"TESTING": True, "WEB_MODE": "local"})

    assert desktop_server._waitress_max_request_body_size() == app.config["MAX_CONTENT_LENGTH"]
    assert app.config["MAX_CONTENT_LENGTH"] == max(40 * 1024 * 1024, 2 * MAX_BYTES) + 5_000_000


@pytest.mark.parametrize("backend", ["auto", "werkzeug", "gunicorn"])
def test_unknown_desktop_http_server_is_rejected(monkeypatch, backend: str) -> None:
    monkeypatch.setenv("FWMIGRATE_DESKTOP_HTTP_SERVER", backend)

    with pytest.raises(ValueError, match="FWMIGRATE_DESKTOP_HTTP_SERVER"):
        desktop_server._bind_local_server(_ok_application, 0)


@pytest.mark.parametrize("threads", ["0", "33", "bad"])
def test_waitress_thread_count_is_bounded(monkeypatch, threads: str) -> None:
    monkeypatch.setenv("FWMIGRATE_DESKTOP_HTTP_SERVER", "waitress")
    monkeypatch.setenv("FWMIGRATE_DESKTOP_HTTP_THREADS", threads)

    with pytest.raises(ValueError, match="FWMIGRATE_DESKTOP_HTTP_THREADS"):
        desktop_server._bind_local_server(_ok_application, 0)


def test_desktop_activity_waits_for_restore_and_tracks_stream(capsys, monkeypatch) -> None:
    def stream(environ, start_response):
        assert activity.resumed.is_set()
        yield b"data"

    activity = desktop_server._DesktopActivity(stream)
    activity.last_work -= 31
    activity.poll()
    activity.poll()
    assert capsys.readouterr().out == "DESKTOP IDLE\n"
    response = activity({}, None)
    def acknowledge(timeout):
        assert timeout > 0
        activity.resumed.set()
        return True

    monkeypatch.setattr(activity.resumed, "wait", acknowledge)
    assert next(response) == b"data"
    assert capsys.readouterr().out == "DESKTOP BUSY\n"
    activity.last_work -= 31
    activity.poll()
    assert not activity.idle
    response.close()
    assert activity.active == 0


def test_desktop_activity_excludes_health_probe_and_tracks_tsf_worker(capsys) -> None:
    activity = desktop_server._DesktopActivity(_ok_application)
    done = threading.Event()
    worker = threading.Thread(target=done.wait, name="tsf-extract-test")
    worker.start()
    try:
        activity.last_work -= 31
        activity.poll()
        assert not activity.idle
    finally:
        done.set()
        worker.join()
    activity.last_work -= 31
    activity.poll()
    assert activity({"PATH_INFO": "/api/capabilities", "REQUEST_METHOD": "GET"}, lambda *_: None) == [b"ok"]
    assert capsys.readouterr().out == "DESKTOP IDLE\n"


def test_native_fmc_file_token_is_purpose_bound_and_one_time(tmp_path):
    from scripts.desktop_runtime.file_store import _DesktopOpenFileStore

    path = tmp_path / "synthetic.tar"
    path.write_bytes(b"synthetic")
    store = _DesktopOpenFileStore()
    token = store.register_fmc(path)
    assert store.consume(token) is None
    selected, identity = store.consume_fmc(token)
    assert selected == path.resolve()
    assert identity[2] == len(b"synthetic")
    assert store.consume_fmc(token) is None
    assert store.consume_fmc(store.register(path)) is None
    token = store.register_fmc(path)
    path.write_bytes(b"changed archive")
    assert store.consume_fmc(token) is None
    assert path.exists()


@pytest.mark.slow
@pytest.mark.integration
@pytest.mark.parametrize("browser_mode", [False, True])
@pytest.mark.parametrize("server_backend", ["wsgiref", "waitress"])
def test_desktop_server_emits_ready_and_serves_static_index(
    tmp_path: Path,
    browser_mode: bool,
    server_backend: str,
) -> None:
    import http.client
    import json
    import os
    import subprocess
    import urllib.error
    import urllib.parse
    import urllib.request

    dist_dir = tmp_path / "frontend_dist"
    dist_dir.mkdir()
    (dist_dir / "index.html").write_text("<html><body>desktop-ok</body></html>", encoding="utf-8")

    repo_root = Path(__file__).resolve().parents[2]
    env = os.environ.copy()
    env["FWMIGRATE_FRONTEND_DIST_DIR"] = str(dist_dir)
    env["FWMIGRATE_WEB_MODE"] = "local"
    env["FWMIGRATE_DESKTOP_HTTP_SERVER"] = server_backend
    env["FWMIGRATE_DESKTOP_HTTP_THREADS"] = "2"
    env["PYTHONPATH"] = str(repo_root / "src") + os.pathsep + str(repo_root)
    desktop_token = "a" * 64
    env["FWMIGRATE_DESKTOP_TOKEN"] = desktop_token
    args = [sys.executable, str(repo_root / "scripts" / "desktop_server.py"), "--port", "0", "--ready-stdout"]
    if browser_mode:
        env.pop("FWMIGRATE_DESKTOP_TOKEN")
        args.append("--browser-mode")

    proc = subprocess.Popen(
        args,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        cwd=str(repo_root),
    )
    try:
        assert proc.stdout is not None
        ready_line = proc.stdout.readline().strip()
        assert ready_line.startswith("READY http://127.0.0.1:")
        url = ready_line.split(" ", 1)[1]
        headers = {} if browser_mode else {"X-Desktop-Token": desktop_token}
        if not browser_mode:
            for path, method in (("", "GET"), ("api/update/install", "POST"), ("_desktop_open/register", "POST")):
                for supplied in ({}, {"X-Desktop-Token": "wrong"}, {"X-Desktop-Token": "\u00e9"}):
                    request = urllib.request.Request(url + path, headers=supplied, method=method)
                    with pytest.raises(urllib.error.HTTPError) as error:
                        urllib.request.urlopen(request, timeout=5)
                    assert error.value.code == 403
                    error.value.close()
        parsed = urllib.parse.urlsplit(url)
        class CountingHTTPConnection(http.client.HTTPConnection):
            connect_count = 0

            def connect(self) -> None:
                self.connect_count += 1
                super().connect()

        connection = CountingHTTPConnection(parsed.hostname, parsed.port, timeout=5)
        expected_http_version = 11 if server_backend == "waitress" else 10
        try:
            connection.request("GET", "/", headers=headers)
            static_response = connection.getresponse()
            assert static_response.status == 200
            assert static_response.version == expected_http_version
            assert "desktop-ok" in static_response.read().decode("utf-8")

            connection.request("GET", "/api/capabilities", headers=headers)
            capabilities_response = connection.getresponse()
            assert capabilities_response.status == 200
            assert capabilities_response.version == expected_http_version
            assert b"live_device_access" in capabilities_response.read()

            transfer_payload = bytes(index % 251 for index in range(2 * 1024 * 1024))
            origin = f"http://{parsed.netloc}"
            connection.request(
                "POST",
                "/_desktop_transfer/register",
                body=transfer_payload,
                headers={**headers, "Origin": origin, "Content-Type": "application/octet-stream"},
            )
            register_response = connection.getresponse()
            assert register_response.status == 201
            transfer_token = json.loads(register_response.read())["token"]

            connection.request("GET", f"/_desktop_transfer/{transfer_token}", headers=headers)
            transfer_response = connection.getresponse()
            assert transfer_response.status == 200
            assert transfer_response.read() == transfer_payload

            connection.request("GET", f"/_desktop_transfer/{transfer_token}", headers=headers)
            assert connection.getresponse().status == 404
            assert connection.connect_count == (1 if server_backend == "waitress" else 5)
        finally:
            connection.close()
    finally:
        if proc.stdin is not None:
            proc.stdin.close()
        proc.wait(timeout=10)


def test_lazy_flask_wsgi_serves_static_before_flask_ready_and_delegates_api(tmp_path: Path) -> None:
    import threading

    dist_dir = tmp_path / "dist"
    assets_dir = dist_dir / "assets"
    assets_dir.mkdir(parents=True)
    (dist_dir / "index.html").write_text("<html>ok</html>", encoding="utf-8")
    (assets_dir / "app.js").write_text("console.log(1)", encoding="utf-8")
    (assets_dir / "app-deadbeef.js").write_text("console.log(2)", encoding="utf-8")

    flask_ready = threading.Event()
    called_paths: list[str] = []

    def fake_flask(environ: dict[str, object], start_response: object) -> list[bytes]:
        called_paths.append(str(environ["PATH_INFO"]))
        body = b'{"ok":true}'
        start_response("200 OK", [("Content-Type", "application/json"), ("Content-Length", str(len(body)))])  # type: ignore[operator]
        return [body]

    wsgi = _LazyFlaskWSGI(dist_dir, flask_ready, {"app": fake_flask})

    def call(method: str, path: str) -> tuple[str, dict[str, str], bytes]:
        captured: dict[str, object] = {}

        def start_response(status: str, headers: list[tuple[str, str]]) -> None:
            captured["status"] = status
            captured["headers"] = {k.lower(): v for k, v in headers}

        body = b"".join(wsgi({"REQUEST_METHOD": method, "PATH_INFO": path}, start_response))
        return str(captured["status"]), captured["headers"], body  # type: ignore[return-value]

    status, headers, body = call("GET", "/")
    assert status == "200 OK"
    assert "text/html" in headers["content-type"]
    assert body == b"<html>ok</html>"

    status, headers, body = call("GET", "/assets/app.js")
    assert status == "200 OK"
    assert "javascript" in headers["content-type"]
    assert body == b"console.log(1)"
    assert headers["cache-control"] == "no-cache"

    status, headers, body = call("GET", "/assets/app-deadbeef.js")
    assert status == "200 OK"
    assert body == b"console.log(2)"
    assert headers["cache-control"] == "public, max-age=31536000, immutable"
    assert called_paths == []

    flask_ready.set()
    status, headers, body = call("GET", "/api/health")
    assert status == "200 OK"
    assert body == b'{"ok":true}'
    assert called_paths == ["/api/health"]


def test_lazy_flask_wsgi_bounds_api_wait_while_factory_is_starting(tmp_path: Path) -> None:
    wsgi = _LazyFlaskWSGI(
        tmp_path,
        threading.Event(),
        {},
        startup_wait_timeout=0.01,
    )
    captured: dict[str, object] = {}

    def start_response(status: str, headers: list[tuple[str, str]]) -> None:
        captured["status"] = status
        captured["headers"] = {key.lower(): value for key, value in headers}

    body = b"".join(wsgi({"REQUEST_METHOD": "GET", "PATH_INFO": "/api/capabilities"}, start_response))
    assert captured["status"] == "503 Service Unavailable"
    assert captured["headers"]["cache-control"] == "no-store, private"  # type: ignore[index]
    assert captured["headers"]["retry-after"] == "1"  # type: ignore[index]
    assert body == b"Backend initialization is still in progress."


def test_native_readiness_waits_for_readable_index_and_cancels(tmp_path: Path) -> None:
    index = tmp_path / "index.html"
    stop = threading.Event()
    threading.Timer(0.05, lambda: index.write_text("<html/>", encoding="utf-8")).start()
    assert _wait_for_frontend_index(index, stop, timeout=1.0)
    assert not _wait_for_frontend_index(tmp_path / "missing.html", stop, timeout=0.05)

    stop.set()
    assert not _wait_for_frontend_index(tmp_path / "later.html", stop, timeout=1.0)


def test_resolve_frontend_dist_prefers_env_override(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    custom_dist = tmp_path / "custom_frontend"
    custom_dist.mkdir()
    monkeypatch.setenv("FWMIGRATE_FRONTEND_DIST_DIR", str(custom_dist))
    assert _resolve_frontend_dist() == custom_dist


@pytest.mark.parametrize("fail", [False, True])
def test_flask_boot_signals_readiness_or_failure(monkeypatch, fail):
    import fwmigrate.web

    app = object()
    events = []

    def create_app():
        if fail:
            raise RuntimeError("synthetic startup failure")
        return app

    monkeypatch.setattr(fwmigrate.web, "create_app", create_app)
    ready, state = threading.Event(), {}
    worker = start_flask_boot_thread(ready, state, record_event=events.append)
    worker.join(timeout=5)
    assert not worker.is_alive()
    assert ready.is_set()
    assert events == ["flask_factory_started", "flask_factory_failed" if fail else "flask_factory_complete"]
    if fail:
        assert isinstance(state["error"], RuntimeError)
        assert "app" not in state
    else:
        assert state["app"] is app


def test_upload_and_export_preferences_are_independent(tmp_path):
    prefs = tmp_path / "settings" / "desktop.json"
    uploads, exports = tmp_path / "uploads", tmp_path / "exports"
    uploads.mkdir()
    exports.mkdir()
    assert _load_last_upload_dir(prefs) == ""
    _save_last_upload_dir(str(uploads), prefs)
    _save_last_save_dir(str(exports), prefs)
    assert _load_last_upload_dir(prefs) == str(uploads)
    assert _load_last_save_dir(prefs) == str(exports)
    uploads.rmdir()
    assert _load_last_upload_dir(prefs) == ""
    assert _load_last_save_dir(prefs) == str(exports)


def test_invalid_preferences_do_not_break_loading(tmp_path):
    prefs = tmp_path / "desktop.json"
    prefs.write_text("{invalid", encoding="utf-8")
    assert _load_last_upload_dir(prefs) == ""
    assert isinstance(_load_last_save_dir(prefs), str)
