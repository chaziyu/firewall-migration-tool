from __future__ import annotations

import http.client
import subprocess
import sys
import threading

import pytest

from scripts import desktop_server


def _ok_application(_environ, start_response):
    body = b"ok"
    start_response("200 OK", [("Content-Type", "text/plain"), ("Content-Length", str(len(body)))])
    return [body]


def test_default_desktop_server_import_does_not_load_wsgiref_fallback() -> None:
    completed = subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys; import scripts.desktop_server; "
            "print('wsgiref.simple_server' in sys.modules)",
        ],
        capture_output=True,
        check=True,
        text=True,
    )

    assert completed.stdout.strip() == "False"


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
        assert adjustments.max_request_body_size == desktop_server._waitress_max_request_body_size()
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


def test_waitress_is_the_default_desktop_http_server(monkeypatch) -> None:
    monkeypatch.delenv("FWMIGRATE_DESKTOP_HTTP_SERVER", raising=False)
    monkeypatch.delenv("FWMIGRATE_DESKTOP_HTTP_THREADS", raising=False)
    server = desktop_server._bind_local_server(_ok_application, 0)

    try:
        assert isinstance(server, desktop_server._WaitressServerAdapter)
        assert 0 < server.server_port < 65536
        assert server._server.adj.threads == 4
    finally:
        server.server_close()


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
