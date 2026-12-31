"""ASGI middleware for static asset serving, desktop token auth, and file transfers."""

from __future__ import annotations

import asyncio
import json
import mimetypes
import re
import secrets
import threading
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from fwmigrate.web_support.static_cache import static_cache_control

from .file_store import (
    MAX_DESKTOP_OPEN_BYTES,
    MAX_DESKTOP_SAVE_BYTES,
    _DesktopOpenFileStore,
    _DesktopTransferStore,
)
from .file_stream import _OwnedFileStream

_STATIC_MIME_TYPES: dict[str, str] = {
    ".html": "text/html; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".mjs": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".ico": "image/x-icon",
    ".woff2": "font/woff2",
    ".woff": "font/woff",
}


def _headers_dict(scope: dict[str, Any]) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in scope.get("headers") or ():
        key = k.decode("latin-1").lower()
        if key not in out:
            out[key] = v.decode("latin-1")
    return out


async def _send_bytes(
    send: Any,
    status: int,
    body: bytes,
    headers: list[tuple[bytes, bytes]] | None = None,
    *,
    head_only: bool = False,
) -> None:
    resp_headers = list(headers or ())
    if not any(k.lower() == b"content-length" for k, _ in resp_headers):
        resp_headers.append((b"content-length", str(len(body)).encode("latin-1")))
    await send({"type": "http.response.start", "status": status, "headers": resp_headers})
    await send({"type": "http.response.body", "body": b"" if head_only else body, "more_body": False})


async def _send_json(send: Any, status: int, payload: dict[str, Any]) -> None:
    body = json.dumps(payload).encode("utf-8")
    await _send_bytes(
        send,
        status,
        body,
        [
            (b"content-type", b"application/json; charset=utf-8"),
            (b"cache-control", b"no-store"),
            (b"x-content-type-options", b"nosniff"),
        ],
    )


async def _read_bounded_body(receive: Any, max_bytes: int) -> bytes:
    buf = bytearray()
    while True:
        message = await receive()
        if message["type"] == "http.disconnect":
            break
        chunk = message.get("body") or b""
        if len(buf) + len(chunk) > max_bytes:
            raise ValueError("Request body too large")
        buf.extend(chunk)
        if not message.get("more_body", False):
            break
    return bytes(buf)


class _LazyDesktopASGI:
    """Serve frontend_dist immediately while FastAPI finishes booting in parallel."""

    def __init__(
        self,
        dist_dir: Path,
        app_ready: threading.Event,
        app_state: dict[str, Any],
        open_file_store: _DesktopOpenFileStore | None = None,
        transfer_store: _DesktopTransferStore | None = None,
        desktop_token: str | None = None,
        require_desktop_token: bool = False,
        startup_wait_timeout: float = 5.0,
    ) -> None:
        self._dist_dir = dist_dir
        self._app_ready = app_ready
        self._app_state = app_state
        self._open_file_store = open_file_store
        self._transfer_store = transfer_store
        self._desktop_token = desktop_token
        self._require_desktop_token = require_desktop_token
        self._startup_wait_timeout = max(0.0, startup_wait_timeout)

    def _has_desktop_token(self, headers: dict[str, str]) -> bool:
        provided = headers.get("x-desktop-token", "")
        return bool(self._desktop_token and provided.isascii() and secrets.compare_digest(provided, self._desktop_token))

    def _same_origin(self, headers: dict[str, str]) -> bool:
        origin = headers.get("origin", "")
        host = headers.get("host", "")
        return bool(origin and host and origin == f"http://{host}")

    def _enter_transfer_request(self) -> Any:
        """Enter the app's updater drain gate once initialized."""
        self._app_ready.wait()
        app = self._app_state.get("app")
        if app is None:
            return None
        controls = getattr(getattr(app, "state", None), "controls", None) or {}
        gate = controls.get("shutdown_gate")
        if gate is None:
            return None
        return gate if gate.enter() else False

    async def _delegate_to_app(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        ready = self._app_ready.is_set()
        if not ready:
            ready = await asyncio.to_thread(self._app_ready.wait, self._startup_wait_timeout)
        if not ready:
            await _send_bytes(
                send,
                503,
                b"Backend initialization is still in progress.",
                [
                    (b"content-type", b"text/plain; charset=utf-8"),
                    (b"cache-control", b"no-store, private"),
                    (b"retry-after", b"1"),
                ],
            )
            return
        if "error" in self._app_state:
            await _send_bytes(
                send,
                500,
                b"Backend initialization failed.",
                [(b"content-type", b"text/plain; charset=utf-8")],
            )
            return
        await self._app_state["app"](scope, receive, send)

    async def _serve_desktop_open(self, method: str, path_info: str, send: Any) -> None:
        if method != "GET":
            await _send_bytes(send, 405, b"Method Not Allowed", [(b"content-type", b"text/plain; charset=utf-8")])
            return
        token = path_info[len("/_desktop_open/"):]
        if not token or "/" in token or self._open_file_store is None:
            await _send_bytes(send, 404, b"Not Found", [(b"content-type", b"text/plain; charset=utf-8")])
            return
        target = self._open_file_store.consume(token)
        if target is None:
            await _send_bytes(send, 404, b"Not Found", [(b"content-type", b"text/plain; charset=utf-8")])
            return
        try:
            size = target.stat().st_size
            fh = target.open("rb")
        except OSError:
            await _send_bytes(send, 404, b"Not Found", [(b"content-type", b"text/plain; charset=utf-8")])
            return
        try:
            await send({
                "type": "http.response.start",
                "status": 200,
                "headers": [
                    (b"content-type", b"application/octet-stream"),
                    (b"content-length", str(size).encode("latin-1")),
                    (b"cache-control", b"no-store"),
                ],
            })
            while True:
                chunk = await asyncio.to_thread(fh.read, 1024 * 1024)
                if not chunk:
                    break
                await send({"type": "http.response.body", "body": chunk, "more_body": True})
            await send({"type": "http.response.body", "body": b"", "more_body": False})
        finally:
            fh.close()

    async def _register_desktop_open(
        self,
        path_info: str,
        method: str,
        headers: dict[str, str],
        receive: Any,
        send: Any,
    ) -> None:
        if method != "POST":
            await _send_json(send, 405, {"error": "Method Not Allowed"})
            return
        if self._open_file_store is None or not self._has_desktop_token(headers):
            await _send_json(send, 403, {"error": "Forbidden"})
            return

        raw_len = headers.get("content-length", "").strip()
        try:
            if raw_len:
                length = int(raw_len)
                if length <= 0 or length > 16384:
                    await _send_json(send, 400, {"error": "Invalid request body size"})
                    return
            raw_body = await _read_bounded_body(receive, 16384)
            payload = json.loads(raw_body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, OSError):
            await _send_json(send, 400, {"error": "Invalid JSON payload"})
            return

        if not isinstance(payload, dict) or not isinstance(payload.get("path"), str) or not payload["path"].strip():
            await _send_json(send, 400, {"error": "Missing file path"})
            return

        target = Path(payload["path"])
        fmc = path_info == "/_desktop_open/register-fmc"
        tsf = path_info == "/_desktop_open/register-tsf"
        local_token = tsf or path_info == "/_desktop_open/register-local"
        if fmc or local_token:
            native = headers.get("x-desktop-native-token", "")
            if (
                not self._require_desktop_token
                or not self._desktop_token
                or not native.isascii()
                or headers.get("origin")
                or headers.get("sec-fetch-site")
                or not secrets.compare_digest(native, self._desktop_token)
            ):
                await _send_json(send, 403, {"error": "Forbidden"})
                return
        try:
            if not target.is_file():
                await _send_json(send, 404, {"error": "File not found"})
                return
            if not fmc and target.stat().st_size > MAX_DESKTOP_OPEN_BYTES:
                await _send_json(send, 400, {"error": "File exceeds desktop upload size limit"})
                return
        except OSError:
            await _send_json(send, 404, {"error": "File not found"})
            return

        try:
            if fmc:
                token = self._open_file_store.register_fmc(target)
            elif local_token:
                token = self._open_file_store.register_local(target, purpose="tsf" if tsf else "checkpoint")
            else:
                token = self._open_file_store.register(target)
        except (OSError, ValueError):
            await _send_json(send, 400, {"error": "Invalid selected file"})
            return
        await _send_json(send, 200, {"token": token})

    async def _register_desktop_transfer(
        self,
        method: str,
        headers: dict[str, str],
        receive: Any,
        send: Any,
    ) -> None:
        if method != "POST":
            await _send_json(send, 405, {"error": "Method Not Allowed"})
            return
        if self._transfer_store is None or not self._same_origin(headers):
            await _send_json(send, 403, {"error": "Forbidden"})
            return
        raw_size = headers.get("content-length", "").strip()
        if not raw_size.isascii() or not raw_size.isdecimal():
            await _send_json(send, 411, {"error": "Content-Length is required"})
            return
        size = int(raw_size)
        if size > MAX_DESKTOP_SAVE_BYTES:
            await _send_json(send, 413, {"error": "Export exceeds desktop save size limit"})
            return
        gate = await asyncio.to_thread(self._enter_transfer_request)
        if gate is False:
            await _send_json(send, 503, {"error": "Application is shutting down"})
            return
        try:
            import io

            raw_body = await _read_bounded_body(receive, size)
            token = await asyncio.to_thread(self._transfer_store.register_stream, io.BytesIO(raw_body), size)
        except ValueError as exc:
            status = 413 if "limit" in str(exc).lower() else 400
            await _send_json(send, status, {"error": str(exc)})
            return
        except OSError:
            await _send_json(send, 500, {"error": "Could not stage desktop export"})
            return
        finally:
            if gate is not None:
                gate.leave()
        await _send_json(send, 201, {"token": token, "size": size})

    async def _serve_desktop_transfer(self, method: str, path_info: str, send: Any) -> None:
        token = path_info[len("/_desktop_transfer/"):]
        if method == "DELETE":
            if self._transfer_store is None or not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
                await _send_bytes(send, 404, b"", [(b"cache-control", b"no-store")])
                return
            if not self._transfer_store.discard_token(token):
                await _send_bytes(send, 404, b"", [(b"cache-control", b"no-store")])
                return
            await _send_bytes(send, 204, b"", [(b"cache-control", b"no-store")])
            return
        if method != "GET":
            await _send_bytes(send, 405, b"", [(b"cache-control", b"no-store")])
            return
        if self._transfer_store is None or not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
            await _send_bytes(send, 404, b"", [(b"cache-control", b"no-store")])
            return
        gate = await asyncio.to_thread(self._enter_transfer_request)
        if gate is False:
            await _send_bytes(send, 503, b"", [(b"cache-control", b"no-store")])
            return
        path = self._transfer_store.consume_transfer(token)
        if path is None:
            if gate is not None:
                gate.leave()
            await _send_bytes(send, 404, b"", [(b"cache-control", b"no-store")])
            return
        try:
            if isinstance(path, Path):
                size = path.stat().st_size
                stream = path.open("rb")
            else:
                stream = path.stream
                size = path.size
                if stream.seek(0, 2) != size:
                    raise OSError("Artifact length changed")
                stream.seek(0)
        except (OSError, ValueError):
            self._transfer_store.discard(path)
            if gate is not None:
                gate.leave()
            await _send_bytes(send, 404, b"", [(b"cache-control", b"no-store")])
            return
        owned = _OwnedFileStream(stream, path, self._transfer_store, gate.leave if gate is not None else None)
        try:
            await send({
                "type": "http.response.start",
                "status": 200,
                "headers": [
                    (b"content-type", b"application/octet-stream"),
                    (b"content-length", str(size).encode("latin-1")),
                    (b"cache-control", b"no-store"),
                    (b"x-content-type-options", b"nosniff"),
                ],
            })
            while True:
                chunk = await asyncio.to_thread(owned._stream.read, 1024 * 1024)
                if not chunk:
                    break
                await send({"type": "http.response.body", "body": chunk, "more_body": True})
            await send({"type": "http.response.body", "body": b"", "more_body": False})
        finally:
            owned.close()

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] == "lifespan":
            while True:
                message = await receive()
                if message["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                elif message["type"] == "lifespan.shutdown":
                    await send({"type": "lifespan.shutdown.complete"})
                    return
        if scope["type"] != "http":
            return

        headers = _headers_dict(scope)
        if self._require_desktop_token and not self._has_desktop_token(headers):
            await _send_bytes(
                send,
                403,
                b"Forbidden",
                [(b"content-type", b"text/plain; charset=utf-8"), (b"cache-control", b"no-store")],
            )
            return

        if self._require_desktop_token:
            scope["fwmigrate.authenticated_desktop"] = True
        method = str(scope.get("method", "GET")).upper()
        path_info = str(scope.get("path", "/") or "/")

        if self._open_file_store is not None and path_info in {
            "/_desktop_open/register",
            "/_desktop_open/register-fmc",
            "/_desktop_open/register-local",
            "/_desktop_open/register-tsf",
        }:
            await self._register_desktop_open(path_info, method, headers, receive, send)
            return
        if self._open_file_store is not None and path_info.startswith("/_desktop_open/"):
            await self._serve_desktop_open(method, path_info, send)
            return
        if (
            self._require_desktop_token
            and self._open_file_store is not None
            and path_info == "/api/fmc-backup/open-local"
            and method == "POST"
            and self._same_origin(headers)
        ):
            scope["fwmigrate.consume_fmc_file"] = self._open_file_store.consume_fmc
        if (
            self._require_desktop_token
            and self._open_file_store is not None
            and path_info == "/api/checkpoint-backup/open-local"
            and method == "POST"
            and self._same_origin(headers)
        ):
            scope["fwmigrate.consume_local_file"] = self._open_file_store.consume_local
        if (
            self._require_desktop_token
            and self._open_file_store is not None
            and path_info == "/api/tsf/open-local"
            and method == "POST"
            and self._same_origin(headers)
        ):
            scope["fwmigrate.consume_tsf_file"] = lambda token: self._open_file_store.consume_local(token, purpose="tsf")
        if path_info == "/_desktop_transfer/register":
            await self._register_desktop_transfer(method, headers, receive, send)
            return
        if path_info.startswith("/_desktop_transfer/"):
            await self._serve_desktop_transfer(method, path_info, send)
            return
        if (
            self._require_desktop_token
            and self._transfer_store is not None
            and (
                (method == "POST" and self._same_origin(headers))
                or (
                    method == "GET"
                    and path_info.startswith("/api/conversion/")
                    and path_info.endswith("/export")
                    and (
                        self._same_origin(headers)
                        or (not headers.get("origin") and headers.get("sec-fetch-site") == "same-origin")
                    )
                )
            )
            and headers.get("x-desktop-transfer") == "1"
        ):
            scope["fwmigrate.register_artifact"] = self._transfer_store.register_artifact

        if self._app_ready.is_set():
            await self._delegate_to_app(scope, receive, send)
            return

        if method in ("GET", "HEAD") and not path_info.startswith("/api/"):
            rel = unquote(path_info.lstrip("/"))
            base = self._dist_dir.resolve()
            if not rel:
                candidate = base / "index.html"
            else:
                candidate = (base / rel).resolve()
                if not candidate.is_relative_to(base):
                    await self._delegate_to_app(scope, receive, send)
                    return
                if candidate.is_dir():
                    candidate = candidate / "index.html"
                elif not candidate.is_file() and "." not in Path(rel).name:
                    candidate = base / "index.html"
            if candidate.is_file():
                data = candidate.read_bytes()
                suffix = candidate.suffix.lower()
                mime = _STATIC_MIME_TYPES.get(suffix) or mimetypes.guess_type(str(candidate))[0] or "application/octet-stream"
                await _send_bytes(
                    send,
                    200,
                    data,
                    [
                        (b"content-type", mime.encode("latin-1")),
                        (b"cache-control", static_cache_control(str(candidate)).encode("latin-1")),
                    ],
                    head_only=(method == "HEAD"),
                )
                return

        await self._delegate_to_app(scope, receive, send)
