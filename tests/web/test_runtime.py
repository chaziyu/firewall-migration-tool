"""Application startup, HTTP serving and shutdown smoke tests."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import http.client
from pathlib import Path
from threading import Event
import threading

import pytest

from fwmigrate.web_asgi import create_asgi_app
from fwmigrate.web_support.local_server import create_local_server
from tests.support.web import make_app, make_client


def test_local_server_serves_http11_on_ipv4_and_localhost(tmp_path) -> None:
    dist = tmp_path / "dist"
    dist.mkdir()
    (dist / "index.html").write_text("<div id='root'>ok</div>", encoding="utf-8")
    app = create_asgi_app(config={"TESTING": True, "WEB_MODE": "local", "FRONTEND_DIST_DIR": str(dist)})

    server = create_local_server(app, host="127.0.0.1", port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_port
        for host in ("127.0.0.1", "localhost"):
            conn = http.client.HTTPConnection(host, port, timeout=3)
            try:
                conn.request("GET", "/api/capabilities")
                resp = conn.getresponse()
                body = resp.read()
                assert resp.status == 200
                assert resp.version == 11
                assert b"live_device_access" in body
                # Second request reuses the keep-alive socket.
                conn.request("GET", "/")
                resp2 = conn.getresponse()
                assert resp2.status == 200
                assert b"ok" in resp2.read()
            finally:
                conn.close()

        if server._companion_socket is not None:
            conn6 = http.client.HTTPConnection("::1", port, timeout=3)
            try:
                conn6.request("GET", "/api/capabilities")
                resp6 = conn6.getresponse()
                assert resp6.status == 200
                assert resp6.version == 11
                assert b"live_device_access" in resp6.read()
            finally:
                conn6.close()
    finally:
        server.shutdown()
        thread.join(timeout=3)


def test_react_build_is_served(tmp_path: Path):
    dist = tmp_path / "dist"
    assets = dist / "assets"
    assets.mkdir(parents=True)
    (dist / "index.html").write_text('<div id="root"></div><script src="/assets/app.js"></script>', encoding="utf-8")
    (assets / "app.js").write_text("React app", encoding="utf-8")
    (assets / "app-deadbeef.js").write_text("Hashed React app", encoding="utf-8")
    fonts = dist / "fonts"
    fonts.mkdir()
    (fonts / "dm-sans.ttf").write_bytes(b"font data")
    (dist / "favicon.svg").write_text("<svg></svg>", encoding="utf-8")

    with make_client(FRONTEND_DIST_DIR=str(dist)) as client:
        assert b'<div id="root"></div>' in client.get("/").content
        assert client.get("/", headers={"Host": "127.0.0.1"}).status_code == 200
        assert client.get("/", headers={"Host": "other.invalid"}).status_code == 400
        assert "immutable" not in client.get("/").headers.get("Cache-Control", "")
        asset_resp = client.get("/assets/app.js")
        assert asset_resp.content == b"React app"
        assert asset_resp.headers.get("Cache-Control") == "no-cache"
        hashed_asset_resp = client.get("/assets/app-deadbeef.js")
        assert hashed_asset_resp.content == b"Hashed React app"
        assert hashed_asset_resp.headers.get("Cache-Control") == "public, max-age=31536000, immutable"
        font_resp = client.get("/fonts/dm-sans.ttf")
        assert font_resp.content == b"font data"
        assert font_resp.headers.get("Cache-Control") == "no-cache"
        assert client.get("/fonts/missing.ttf").status_code == 404
        assert client.get("/fonts/../index.html").status_code == 404
        assert client.get("/fonts/%2e%2e/index.html").status_code == 404
        assert client.get("/favicon.svg").content == b"<svg></svg>"
        assert client.get("/favicon.ico").status_code == 200
        assert client.get("/legacy").status_code == 404
        assert client.get("/static/app.js").status_code == 404


def test_react_route_reports_missing_build(tmp_path: Path):
    with make_client(FRONTEND_DIST_DIR=str(tmp_path / "missing")) as client:
        response = client.get("/")
        assert response.status_code == 503
        assert response.json()["error"] == "Frontend build is unavailable"


def test_update_shutdown_gate_blocks_and_resumes_loopback_api_work():
    with make_client(WEB_MODE="local") as client:
        prepared = client.post("/api/update/prepare-shutdown")
        assert prepared.status_code == 200
        assert prepared.json() == {"success": True, "drained": True}

        blocked = client.get("/api/vendors")
        assert blocked.status_code == 503
        assert blocked.json()["error_code"] == "server_shutting_down"

        resumed = client.post("/api/update/cancel-shutdown")
        assert resumed.status_code == 200
        assert client.get("/api/vendors").status_code == 200


@pytest.mark.parametrize("failure", [None, ValueError, RuntimeError])
def test_concurrent_processing_and_recovery(failure):
    from fastapi.testclient import TestClient

    app = make_app(MAX_CONCURRENT_REQUESTS=2)
    entered = [Event(), Event()]
    release = Event()

    @app.post("/api/block/{number}")
    def block(number: int):
        entered[number].set()
        assert release.wait(5)
        if failure:
            raise failure("SYNTHETIC_PRIVATE_SECRET")
        return {"success": True}

    def _client():
        return TestClient(app, base_url="http://127.0.0.1:5000", client=("127.0.0.1", 50000), raise_server_exceptions=False)

    with ThreadPoolExecutor(max_workers=6) as pool:
        active = [pool.submit(lambda n=n: _client().post(f"/api/block/{n}")) for n in range(2)]
        try:
            assert all(event.wait(5) for event in entered)
            rejected = [pool.submit(lambda: _client().post("/api/preview")) for _ in range(4)]
            for pending in rejected:
                response = pending.result(timeout=2)
                assert response.status_code == 429
                assert response.json()["error_code"] == "server_busy"
                assert response.headers["Retry-After"] == "1"
            assert _client().get("/api/vendors").status_code == 200
        finally:
            release.set()
        for pending in active:
            status = pending.result(timeout=5).status_code
            assert status == (200 if failure is None else 400 if failure is ValueError else 500)
    # A rejected request must never release a permit it did not acquire.
    semaphore = app.state.controls["semaphore"]
    assert semaphore.acquire(blocking=False)
    assert semaphore.acquire(blocking=False)
    assert not semaphore.acquire(blocking=False)
    semaphore.release()
    semaphore.release()
    for _ in range(3):
        assert _client().post("/api/preview").status_code == 400
