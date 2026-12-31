"""Standalone direct, bounded, socket-free ASGI 3.0 transport for Static Web."""

from __future__ import annotations

import gc
import json
import secrets
from time import perf_counter
from urllib.parse import urlsplit

_app = None
_origin = None
_session_id = None
_max_request_bytes = 64 * 1024 * 1024
_max_response_bytes = 48 * 1024 * 1024
_BLOCKED_EXACT = frozenset({
    "/api/source/exposure-probe",
    "/api/collection/test",
    "/api/collection/discover",
    "/api/collection/collect",
})
_MOUNT_ROUTES = frozenset({
    ("POST", "/api/preview"),
    ("POST", "/api/source/sanitize"),
    ("POST", "/api/fortigate/portable-cli"),
    ("POST", "/api/source/config-diff"),
    ("POST", "/api/checkpoint-backup/upload"),
    ("POST", "/api/fmc-backup/upload"),
    ("POST", "/api/tsf/upload"),
})
_STRIP_REQ = frozenset({"host", "cookie", "content-length", "authorization"})
_STRIP_RESP = frozenset({"set-cookie", "content-length", "content-encoding", "transfer-encoding", "connection"})
_MIB = 1024 * 1024


class _ResponseLimitExceeded(BaseException):
    """Aborts ASGI streaming immediately without triggering app Exception handlers."""

    def __init__(self, size_bytes: int) -> None:
        super().__init__(size_bytes)
        self.size_bytes = size_bytes


def get_session_id() -> str:
    """Return the worker-local session identity (isolated to one browser tab)."""
    global _session_id
    if _session_id is None:
        _session_id = secrets.token_urlsafe(32)
    return _session_id


def initialize(origin: str, *, wasm_enabled: bool = True, wasm_modules: str = "[]", export_formats=None) -> str:
    """Initialize standalone FastAPI ASGI runtime with zero Flask/WSGI dependency."""
    global _app, _origin, _session_id
    if not wasm_enabled:
        raise RuntimeError("Static Web requires compiled WASM extensions.")
    started = perf_counter()
    from fwmigrate.native_runtime import configure_wasm_extensions
    from fwmigrate.runtime_config import SUPPORTED_EXPORT_FORMATS

    configure_wasm_extensions(json.loads(wasm_modules))
    configured = perf_counter()
    from fwmigrate.web_asgi import create_asgi_app

    imported = perf_counter()
    _origin = origin
    _session_id = secrets.token_urlsafe(32)
    resolved_formats = list(SUPPORTED_EXPORT_FORMATS) if export_formats is None else json.loads(export_formats)
    _app = create_asgi_app(
        config={
            "WEB_MODE": "public",
            "BROWSER_RUNTIME": True,
            "ALLOWED_HOSTS": [urlsplit(origin).hostname],
            "WORKSPACE_ROOT": "/tmp/fwmigrate-browser",
            "TSF_EXPORT_FORMATS": resolved_formats,
            "MAX_CONTENT_LENGTH": _max_request_bytes,
        },
        get_session_id=get_session_id,
    )
    finished = perf_counter()
    return json.dumps({
        "nativeConfigurationMs": round((configured - started) * 1000),
        "backendImportMs": round((imported - configured) * 1000),
        "flaskCreationMs": 0,
        "transportSetupMs": round((finished - imported) * 1000),
    })


def complete_wasm_package(modules: str, loaded: bool) -> None:
    from fwmigrate.native_runtime import complete_wasm_package as complete, load_extension

    names = json.loads(modules)
    complete(names, loaded=loaded)
    if not loaded:
        raise RuntimeError(f"Required WASM package failed to load: {', '.join(names)}")
    for name in names:
        if load_extension(name) is None:
            raise ImportError(f"Required WASM extension unavailable: {name}")


def _reply(status: int, payload: dict):
    headers = [["Content-Type", "application/json"], ["Cache-Control", "no-store"], ["X-FMT-Dispatch", "asgi"]]
    return status, json.dumps(headers), json.dumps(payload).encode("utf-8")


def _reset_workspace_caches() -> None:
    from fwmigrate.web_asgi import clear_temporary_state

    if _app is not None:
        clear_temporary_state(_app.state.host_app)
    gc.collect()


def active_archive_path():
    if _app is None:
        return None
    workspace = _app.state.host_app.extensions.get("fmc_backup_workspace")
    return workspace.active_path() if workspace else None


def finish_archive_request() -> str:
    """Trim materialized TSF files after response while retaining immutable input mounts."""
    if _app is None:
        return "[]"
    paths = []
    active = active_archive_path()
    if active:
        paths.append(str(active))
    sessions = _app.state.host_app.extensions.get("tsf_session_manager")
    if sessions is not None:
        for storage in sessions.archive_storages():
            storage.trim()
            paths.append(str(storage.source))
    return json.dumps(paths)


async def dispatch(metadata: str, body: bytes, mounted=None, progress=None):
    """Dispatch Static Web API requests directly to FastAPI with bounded streaming."""
    if _app is None:
        raise RuntimeError("ASGI adapter is not initialized.")
    request = json.loads(metadata)
    if not isinstance(request, dict) or not isinstance(request.get("path"), str) or not isinstance(request.get("method"), str):
        return _reply(400, {"success": False, "error": "Invalid local API request"})
    parsed = urlsplit(request["path"])
    route = parsed.path.rstrip("/")
    method = request["method"]
    if parsed.scheme or parsed.netloc or not route.startswith("/api/"):
        return _reply(404, {"success": False, "error": "Unknown local API"})
    if route.startswith("/api/update") or route in _BLOCKED_EXACT:
        return _reply(403, {"success": False, "ok": False, "error": "This function requires the desktop or server runtime."})
    if method == "POST" and route == "/api/session/reset":
        _reset_workspace_caches()
        return _reply(200, {"success": True})
    if len(body) > _max_request_bytes:
        return _reply(413, {"success": False, "error": "Browser request exceeds 64 MiB. Use the desktop application for this configuration."})
    if mounted is not None and not isinstance(mounted, str):
        return _reply(400, {"success": False, "error": "Invalid mounted file path"})
    if mounted and (method, route) not in _MOUNT_ROUTES:
        return _reply(403, {"success": False, "error": "Unsupported mounted file operation"})

    origin = urlsplit(_origin or "http://localhost")
    scheme, host = origin.scheme or "http", origin.hostname or "localhost"
    headers = [(b"host", (origin.netloc or host).encode("latin-1"))]
    for k, v in request.get("headers") or ():
        if str(k).lower() not in _STRIP_REQ:
            headers.append((str(k).lower().encode("latin-1"), str(v).encode("latin-1")))
    headers.append((b"content-length", str(len(body)).encode("latin-1")))

    scope = {
        "type": "http", "asgi": {"version": "3.0", "spec_version": "2.3"}, "http_version": "1.1",
        "method": method, "scheme": scheme, "path": parsed.path, "raw_path": parsed.path.encode("latin-1"),
        "query_string": parsed.query.encode("latin-1"), "root_path": "", "headers": headers,
        "client": ("192.0.2.1", 0), "server": (host, origin.port or (443 if scheme == "https" else 80)),
        "fwmigrate.browser_progress": progress,
    }
    if mounted:
        scope["fwmigrate.browser_mount"] = mounted
        scope["fwmigrate.browser_form"] = request.get("form") if isinstance(request.get("form"), dict) else {}

    sent, status, out_headers, declared = False, 500, [], None
    payload = bytearray()

    async def receive():
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    async def send(message):
        nonlocal status, out_headers, declared
        if message["type"] == "http.response.start":
            status = int(message.get("status", 500))
            for rk, rv in message.get("headers") or ():
                k, v = rk.decode("latin-1"), rv.decode("latin-1")
                low = k.lower()
                if low == "content-length":
                    try:
                        declared = int(v)
                    except ValueError:
                        declared = None
                if low not in _STRIP_RESP:
                    out_headers.append([k, v])
            if declared is not None and declared > _max_response_bytes:
                raise _ResponseLimitExceeded(declared)
        elif message["type"] == "http.response.body":
            chunk = message.get("body") or b""
            if chunk:
                if len(payload) + len(chunk) > _max_response_bytes:
                    size = declared or (len(payload) + len(chunk))
                    payload.clear()
                    raise _ResponseLimitExceeded(size)
                payload.extend(chunk)

    try:
        await _app(scope, receive, send)
    except _ResponseLimitExceeded as exc:
        return _reply(413, {
            "success": False, "error_code": "browser_response_limit", "response_bytes": exc.size_bytes,
            "error": f"Local response exceeds 48 MiB during local operation ({exc.size_bytes / _MIB:.1f} MiB). Use the desktop application for this configuration.",
        })
    return status, json.dumps(out_headers), bytes(payload)
