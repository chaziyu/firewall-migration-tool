from __future__ import annotations

import threading
from pathlib import Path
from scripts.desktop_runtime.middleware import _LazyFlaskWSGI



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
