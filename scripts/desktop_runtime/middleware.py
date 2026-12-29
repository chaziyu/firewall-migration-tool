"""WSGI middleware for static asset serving, desktop token auth, and file transfers."""

from __future__ import annotations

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


class _LazyFlaskWSGI:
    """Serve frontend_dist immediately while Flask finishes booting in parallel."""

    def __init__(
        self,
        dist_dir: Path,
        flask_ready: threading.Event,
        flask_state: dict[str, Any],
        open_file_store: _DesktopOpenFileStore | None = None,
        transfer_store: _DesktopTransferStore | None = None,
        desktop_token: str | None = None,
        require_desktop_token: bool = False,
        startup_wait_timeout: float = 5.0,
    ) -> None:
        self._dist_dir = dist_dir
        self._flask_ready = flask_ready
        self._flask_state = flask_state
        self._open_file_store = open_file_store
        self._transfer_store = transfer_store
        self._desktop_token = desktop_token
        self._require_desktop_token = require_desktop_token
        self._startup_wait_timeout = max(0.0, startup_wait_timeout)

    def _has_desktop_token(self, environ: dict[str, Any]) -> bool:
        provided = str(environ.get("HTTP_X_DESKTOP_TOKEN") or "")
        return bool(self._desktop_token and provided.isascii() and secrets.compare_digest(provided, self._desktop_token))

    def _delegate_to_flask(self, environ: dict[str, Any], start_response: Any) -> Any:
        if not self._flask_ready.wait(self._startup_wait_timeout):
            body = b"Backend initialization is still in progress."
            start_response(
                "503 Service Unavailable",
                [
                    ("Content-Type", "text/plain; charset=utf-8"),
                    ("Content-Length", str(len(body))),
                    ("Cache-Control", "no-store, private"),
                    ("Retry-After", "1"),
                ],
            )
            return [body]
        if "error" in self._flask_state:
            body = b"Backend initialization failed."
            start_response(
                "500 Internal Server Error",
                [("Content-Type", "text/plain; charset=utf-8"), ("Content-Length", str(len(body)))],
            )
            return [body]
        return self._flask_state["app"](environ, start_response)

    def _serve_desktop_open(
        self,
        method: str,
        path_info: str,
        start_response: Any,
    ) -> Any:
        if method != "GET":
            body = b"Method Not Allowed"
            start_response(
                "405 Method Not Allowed",
                [("Content-Type", "text/plain; charset=utf-8"), ("Content-Length", str(len(body)))],
            )
            return [body]
        token = path_info[len("/_desktop_open/"):]
        if not token or "/" in token or self._open_file_store is None:
            body = b"Not Found"
            start_response(
                "404 Not Found",
                [("Content-Type", "text/plain; charset=utf-8"), ("Content-Length", str(len(body)))],
            )
            return [body]
        target = self._open_file_store.consume(token)
        if target is None:
            body = b"Not Found"
            start_response(
                "404 Not Found",
                [("Content-Type", "text/plain; charset=utf-8"), ("Content-Length", str(len(body)))],
            )
            return [body]
        try:
            size = target.stat().st_size
            fh = target.open("rb")
        except OSError:
            body = b"Not Found"
            start_response(
                "404 Not Found",
                [("Content-Type", "text/plain; charset=utf-8"), ("Content-Length", str(len(body)))],
            )
            return [body]
        start_response(
            "200 OK",
            [
                ("Content-Type", "application/octet-stream"),
                ("Content-Length", str(size)),
                ("Cache-Control", "no-store"),
            ],
        )

        def _stream() -> Any:
            with fh:
                while True:
                    chunk = fh.read(1024 * 1024)
                    if not chunk:
                        break
                    yield chunk

        return _stream()

    def _register_desktop_open(
        self,
        environ: dict[str, Any],
        method: str,
        start_response: Any,
    ) -> Any:
        def _json_error(status: str, message: str) -> list[bytes]:
            body = json.dumps({"error": message}).encode("utf-8")
            start_response(
                status,
                [
                    ("Content-Type", "application/json; charset=utf-8"),
                    ("Content-Length", str(len(body))),
                    ("Cache-Control", "no-store"),
                ],
            )
            return [body]

        if method != "POST":
            return _json_error("405 Method Not Allowed", "Method Not Allowed")
        if self._open_file_store is None or not self._has_desktop_token(environ):
            return _json_error("403 Forbidden", "Forbidden")

        raw_len = str(environ.get("CONTENT_LENGTH") or "").strip()
        wsgi_input = environ.get("wsgi.input")
        if wsgi_input is None:
            return _json_error("400 Bad Request", "Missing request body")
        try:
            if raw_len:
                length = int(raw_len)
                if length <= 0 or length > 16384:
                    return _json_error("400 Bad Request", "Invalid request body size")
                raw_body = wsgi_input.read(length)
            else:
                raw_body = wsgi_input.read(16385)
                if len(raw_body) > 16384:
                    return _json_error("400 Bad Request", "Request body too large")
            payload = json.loads(raw_body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, OSError):
            return _json_error("400 Bad Request", "Invalid JSON payload")

        if not isinstance(payload, dict) or not isinstance(payload.get("path"), str) or not payload["path"].strip():
            return _json_error("400 Bad Request", "Missing file path")

        target = Path(payload["path"])
        fmc = environ.get("PATH_INFO") == "/_desktop_open/register-fmc"
        tsf = environ.get("PATH_INFO") == "/_desktop_open/register-tsf"
        local_token = tsf or environ.get("PATH_INFO") == "/_desktop_open/register-local"
        # Normal desktop authentication is injected into renderer requests.
        # Direct file registration additionally requires the native-only header.
        if fmc or local_token:
            native = str(environ.get("HTTP_X_DESKTOP_NATIVE_TOKEN") or "")
            if (not self._require_desktop_token or not self._desktop_token or not native.isascii()
                    or environ.get("HTTP_ORIGIN") or environ.get("HTTP_SEC_FETCH_SITE")
                    or not secrets.compare_digest(native, self._desktop_token)):
                return _json_error("403 Forbidden", "Forbidden")
        try:
            if not target.is_file():
                return _json_error("404 Not Found", "File not found")
            if not fmc and target.stat().st_size > MAX_DESKTOP_OPEN_BYTES:
                return _json_error("400 Bad Request", "File exceeds desktop upload size limit")
        except OSError:
            return _json_error("404 Not Found", "File not found")

        try:
            if fmc:
                token = self._open_file_store.register_fmc(target)
            elif local_token:
                token = self._open_file_store.register_local(target, purpose="tsf" if tsf else "checkpoint")
            else:
                token = self._open_file_store.register(target)
        except (OSError, ValueError):
            return _json_error("400 Bad Request", "Invalid selected file")
        body = json.dumps({"token": token}).encode("utf-8")
        start_response(
            "200 OK",
            [
                ("Content-Type", "application/json; charset=utf-8"),
                ("Content-Length", str(len(body))),
                ("Cache-Control", "no-store"),
            ],
        )
        return [body]

    def _same_origin(self, environ: dict[str, Any]) -> bool:
        origin = str(environ.get("HTTP_ORIGIN") or "")
        host = str(environ.get("HTTP_HOST") or "")
        return bool(origin and host and origin == f"http://{host}")

    def _enter_transfer_request(self) -> Any:
        """Enter Flask's updater drain gate once the app has initialized."""
        self._flask_ready.wait()
        app = self._flask_state.get("app")
        if app is None:
            return None
        controls = app.extensions.get("request_controls", {})
        gate = controls.get("shutdown_gate")
        if gate is None:
            return None
        return gate if gate.enter() else False

    def _register_desktop_transfer(
        self,
        environ: dict[str, Any],
        method: str,
        start_response: Any,
    ) -> Any:
        def _respond(status: str, payload: dict[str, Any]) -> list[bytes]:
            body = json.dumps(payload).encode("utf-8")
            start_response(status, [
                ("Content-Type", "application/json; charset=utf-8"),
                ("Content-Length", str(len(body))),
                ("Cache-Control", "no-store"),
                ("X-Content-Type-Options", "nosniff"),
            ])
            return [body]

        if method != "POST":
            return _respond("405 Method Not Allowed", {"error": "Method Not Allowed"})
        if self._transfer_store is None or not self._same_origin(environ):
            return _respond("403 Forbidden", {"error": "Forbidden"})
        raw_size = str(environ.get("CONTENT_LENGTH") or "").strip()
        if not raw_size.isascii() or not raw_size.isdecimal():
            return _respond("411 Length Required", {"error": "Content-Length is required"})
        size = int(raw_size)
        if size > MAX_DESKTOP_SAVE_BYTES:
            return _respond("413 Content Too Large", {"error": "Export exceeds desktop save size limit"})
        stream = environ.get("wsgi.input")
        if stream is None:
            return _respond("400 Bad Request", {"error": "Missing request body"})
        gate = self._enter_transfer_request()
        if gate is False:
            return _respond("503 Service Unavailable", {"error": "Application is shutting down"})
        try:
            token = self._transfer_store.register_stream(stream, size)
        except ValueError as exc:
            status = "413 Content Too Large" if "limit" in str(exc).lower() else "400 Bad Request"
            return _respond(status, {"error": str(exc)})
        except OSError:
            return _respond("500 Internal Server Error", {"error": "Could not stage desktop export"})
        finally:
            if gate is not None:
                gate.leave()
        return _respond("201 Created", {"token": token, "size": size})

    def _serve_desktop_transfer(
        self,
        method: str,
        path_info: str,
        start_response: Any,
    ) -> Any:
        token = path_info[len("/_desktop_transfer/"):]
        if method == "DELETE":
            if self._transfer_store is None or not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
                start_response("404 Not Found", [("Content-Length", "0"), ("Cache-Control", "no-store")])
                return [b""]
            if not self._transfer_store.discard_token(token):
                start_response("404 Not Found", [("Content-Length", "0"), ("Cache-Control", "no-store")])
                return [b""]
            start_response("204 No Content", [("Content-Length", "0"), ("Cache-Control", "no-store")])
            return [b""]
        if method != "GET":
            start_response("405 Method Not Allowed", [("Content-Length", "0"), ("Cache-Control", "no-store")])
            return [b""]
        if self._transfer_store is None or not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
            start_response("404 Not Found", [("Content-Length", "0"), ("Cache-Control", "no-store")])
            return [b""]
        gate = self._enter_transfer_request()
        if gate is False:
            start_response("503 Service Unavailable", [("Content-Length", "0"), ("Cache-Control", "no-store")])
            return [b""]
        path = self._transfer_store.consume_transfer(token)
        if path is None:
            start_response("404 Not Found", [("Content-Length", "0"), ("Cache-Control", "no-store")])
            if gate is not None:
                gate.leave()
            return [b""]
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
            start_response("404 Not Found", [("Content-Length", "0"), ("Cache-Control", "no-store")])
            if gate is not None:
                gate.leave()
            return [b""]
        owned = _OwnedFileStream(stream, path, self._transfer_store, gate.leave if gate is not None else None)
        try:
            start_response("200 OK", [
                ("Content-Type", "application/octet-stream"),
                ("Content-Length", str(size)),
                ("Cache-Control", "no-store"),
                ("X-Content-Type-Options", "nosniff"),
            ])
        except BaseException:
            owned.close()
            raise
        return owned

    def __call__(self, environ: dict[str, Any], start_response: Any) -> Any:
        if self._require_desktop_token and not self._has_desktop_token(environ):
            start_response(
                "403 Forbidden",
                [("Content-Type", "text/plain; charset=utf-8"), ("Content-Length", "9"), ("Cache-Control", "no-store")],
            )
            return [b"Forbidden"]
        # Trusted WSGI marker, set only after native desktop token authentication.
        if self._require_desktop_token:
            environ["fwmigrate.authenticated_desktop"] = True
        method = str(environ.get("REQUEST_METHOD", "GET")).upper()
        path_info = str(environ.get("PATH_INFO", "/") or "/")
        if self._open_file_store is not None and path_info in {
            "/_desktop_open/register",
            "/_desktop_open/register-fmc",
            "/_desktop_open/register-local",
            "/_desktop_open/register-tsf",
        }:
            return self._register_desktop_open(environ, method, start_response)
        if self._open_file_store is not None and path_info.startswith("/_desktop_open/"):
            return self._serve_desktop_open(method, path_info, start_response)
        if (self._require_desktop_token and self._open_file_store is not None
                and path_info == "/api/fmc-backup/open-local" and method == "POST"
                and self._same_origin(environ)):
            environ["fwmigrate.consume_fmc_file"] = self._open_file_store.consume_fmc
        if (self._require_desktop_token and self._open_file_store is not None
                and path_info == "/api/checkpoint-backup/open-local" and method == "POST"
                and self._same_origin(environ)):
            environ["fwmigrate.consume_local_file"] = self._open_file_store.consume_local
        if (self._require_desktop_token and self._open_file_store is not None
                and path_info == "/api/tsf/open-local" and method == "POST" and self._same_origin(environ)):
            environ["fwmigrate.consume_tsf_file"] = lambda token: self._open_file_store.consume_local(token, purpose="tsf")
        if path_info == "/_desktop_transfer/register":
            return self._register_desktop_transfer(environ, method, start_response)
        if path_info.startswith("/_desktop_transfer/"):
            return self._serve_desktop_transfer(method, path_info, start_response)
        if (
            self._require_desktop_token and self._transfer_store is not None
            and ((method == "POST" and self._same_origin(environ)) or (
                method == "GET" and path_info.startswith("/api/conversion/") and path_info.endswith("/export")
                and (self._same_origin(environ) or (not environ.get("HTTP_ORIGIN")
                     and environ.get("HTTP_SEC_FETCH_SITE") == "same-origin"))
            ))
            and environ.get("HTTP_X_DESKTOP_TRANSFER") == "1"
        ):
            environ["fwmigrate.register_artifact"] = self._transfer_store.register_artifact
        if self._flask_ready.is_set():
            return self._delegate_to_flask(environ, start_response)
        if method in ("GET", "HEAD") and not path_info.startswith("/api/"):
            rel = unquote(path_info.lstrip("/"))
            base = self._dist_dir.resolve()
            if not rel:
                candidate = base / "index.html"
            else:
                candidate = (base / rel).resolve()
                if not candidate.is_relative_to(base):
                    return self._delegate_to_flask(environ, start_response)
                if candidate.is_dir():
                    candidate = candidate / "index.html"
                elif not candidate.is_file() and "." not in Path(rel).name:
                    candidate = base / "index.html"
            if candidate.is_file():
                data = candidate.read_bytes()
                suffix = candidate.suffix.lower()
                mime = _STATIC_MIME_TYPES.get(suffix) or mimetypes.guess_type(str(candidate))[0] or "application/octet-stream"
                start_response(
                    "200 OK",
                    [
                        ("Content-Type", mime),
                        ("Content-Length", str(len(data))),
                        ("Cache-Control", static_cache_control(str(candidate))),
                    ],
                )
                return [] if method == "HEAD" else [data]

        return self._delegate_to_flask(environ, start_response)
