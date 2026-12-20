from __future__ import annotations

import io
import json
import threading
from pathlib import Path
from scripts.desktop_runtime.file_store import _DesktopOpenFileStore, _DesktopTransferStore, MAX_DESKTOP_SAVE_BYTES
from scripts.desktop_runtime.middleware import _LazyFlaskWSGI



def test_lazy_wsgi_register_desktop_open_requires_token_and_streams(tmp_path: Path) -> None:
    dist_dir = tmp_path / "dist"
    dist_dir.mkdir()
    sample = tmp_path / "large-tsf.zip"
    payload = b"PK\x03\x04desktop-register-stream"
    sample.write_bytes(payload)

    store = _DesktopOpenFileStore()
    wsgi = _LazyFlaskWSGI(
        dist_dir,
        threading.Event(),
        {},
        open_file_store=store,
        desktop_token="secret-desktop-token",
    )

    def call(
        method: str,
        path: str,
        *,
        body: bytes = b"",
        token: str | None = None,
    ) -> tuple[str, dict[str, str], bytes]:
        captured: dict[str, object] = {}

        def start_response(status: str, headers: list[tuple[str, str]]) -> None:
            captured["status"] = status
            captured["headers"] = {k.lower(): v for k, v in headers}

        environ: dict[str, object] = {
            "REQUEST_METHOD": method,
            "PATH_INFO": path,
            "CONTENT_LENGTH": str(len(body)),
            "wsgi.input": io.BytesIO(body),
        }
        if token is not None:
            environ["HTTP_X_DESKTOP_TOKEN"] = token
        resp = b"".join(wsgi(environ, start_response))
        return str(captured["status"]), captured["headers"], resp  # type: ignore[return-value]

    req_body = json.dumps({"path": str(sample)}).encode("utf-8")

    # Missing or wrong token must be rejected.
    status_missing, _, _ = call("POST", "/_desktop_open/register", body=req_body)
    assert status_missing == "403 Forbidden"
    status_wrong, _, _ = call("POST", "/_desktop_open/register", body=req_body, token="wrong")
    assert status_wrong == "403 Forbidden"

    # Missing file returns 404 even with valid token.
    missing_body = json.dumps({"path": str(tmp_path / "does-not-exist.zip")}).encode("utf-8")
    status_404, _, _ = call("POST", "/_desktop_open/register", body=missing_body, token="secret-desktop-token")
    assert status_404 == "404 Not Found"

    # Valid token registers and allows one-time GET download.
    status_ok, _, resp_body = call("POST", "/_desktop_open/register", body=req_body, token="secret-desktop-token")
    assert status_ok == "200 OK"
    issued = json.loads(resp_body.decode("utf-8"))
    tok = issued["token"]
    assert isinstance(tok, str) and tok

    get_status, _, get_body = call("GET", f"/_desktop_open/{tok}")
    assert get_status == "200 OK"
    assert get_body == payload

    replay_status, _, _ = call("GET", f"/_desktop_open/{tok}")
    assert replay_status == "404 Not Found"


def test_lazy_wsgi_registers_authenticated_bounded_one_time_export_stream(tmp_path: Path) -> None:
    dist_dir = tmp_path / "dist"
    dist_dir.mkdir()
    store = _DesktopTransferStore()
    flask_ready = threading.Event()
    flask_ready.set()
    wsgi = _LazyFlaskWSGI(
        dist_dir,
        flask_ready,
        {},
        transfer_store=store,
        desktop_token="secret-desktop-token",
        require_desktop_token=True,
    )

    def call(
        method: str,
        path: str,
        *,
        body: bytes = b"",
        token: str | None = None,
        size: str | None = None,
        origin: str | None = "http://127.0.0.1:5050",
    ):
        captured: dict[str, object] = {}

        def start_response(status: str, headers: list[tuple[str, str]]) -> None:
            captured["status"] = status
            captured["headers"] = {key.lower(): value for key, value in headers}

        environ: dict[str, object] = {
            "REQUEST_METHOD": method,
            "PATH_INFO": path,
            "CONTENT_LENGTH": size if size is not None else str(len(body)),
            "HTTP_HOST": "127.0.0.1:5050",
            "wsgi.input": io.BytesIO(body),
        }
        if origin is not None:
            environ["HTTP_ORIGIN"] = origin
        if token is not None:
            environ["HTTP_X_DESKTOP_TOKEN"] = token
        response = b"".join(wsgi(environ, start_response))
        return str(captured["status"]), captured.get("headers", {}), response

    payload = b"PK\x03\x04" + (b"export" * 150_000)
    status_missing, _, _ = call("POST", "/_desktop_transfer/register", body=payload)
    assert status_missing == "403 Forbidden"
    status_origin, _, _ = call(
        "POST", "/_desktop_transfer/register", body=payload,
        token="secret-desktop-token", origin="https://untrusted.example",
    )
    assert status_origin == "403 Forbidden"
    status_large, _, _ = call(
        "POST", "/_desktop_transfer/register", body=b"",
        token="secret-desktop-token", size=str(MAX_DESKTOP_SAVE_BYTES + 1),
    )
    assert status_large == "413 Content Too Large"

    status, headers, response_body = call(
        "POST", "/_desktop_transfer/register", body=payload,
        token="secret-desktop-token",
    )
    assert status == "201 Created"
    assert headers["cache-control"] == "no-store"
    token = json.loads(response_body)["token"]
    stream_status, stream_headers, streamed = call(
        "GET", f"/_desktop_transfer/{token}", token="secret-desktop-token",
    )
    assert stream_status == "200 OK"
    assert stream_headers["content-type"] == "application/octet-stream"
    assert int(stream_headers["content-length"]) == len(payload)
    assert streamed == payload
    replay_status, _, _ = call("GET", f"/_desktop_transfer/{token}", token="secret-desktop-token")
    assert replay_status == "404 Not Found"
