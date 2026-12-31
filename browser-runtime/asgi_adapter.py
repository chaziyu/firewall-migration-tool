"""Direct, bounded, socket-free ASGI 3.0 transport for Static Web PoC."""

from __future__ import annotations

import json
from time import perf_counter
from urllib.parse import urlsplit

_app = None
_origin = None
_max_request_bytes = 64 * 1024 * 1024
_max_response_bytes = 48 * 1024 * 1024
_ALLOWED_ROUTE = "/api/source/sanitize"
_STRIP_REQ = frozenset({"host", "cookie", "content-length", "authorization"})
_STRIP_RESP = frozenset({"set-cookie", "content-length", "content-encoding", "transfer-encoding", "connection"})
_MIB = 1024 * 1024


def initialize() -> str:
    """Lazily construct the FastAPI sanitizer app sharing WSGI runtime state."""
    global _app, _origin, _max_request_bytes, _max_response_bytes
    if _app is not None:
        return json.dumps({"asgiInitMs": 0, "reused": True})
    started = perf_counter()
    import wsgi_adapter
    from fwmigrate.web_api.sanitizer_asgi import create_sanitizer_app

    flask_app, origin, _max_request_bytes, _max_response_bytes = wsgi_adapter.shared_context()
    _origin = origin
    _app = create_sanitizer_app(flask_app, get_session_id=wsgi_adapter.get_session_id)
    return json.dumps({"asgiInitMs": round((perf_counter() - started) * 1000), "reused": False})


def _reply(status: int, payload: dict):
    headers = [["Content-Type", "application/json"], ["Cache-Control", "no-store"], ["X-FMT-Dispatch", "asgi"]]
    return status, json.dumps(headers), json.dumps(payload).encode("utf-8")


async def dispatch(metadata: str, body: bytes, mounted=None, progress=None):
    """Dispatch POST /api/source/sanitize directly to FastAPI with bounded I/O."""
    del progress
    if _app is None:
        initialize()
    request = json.loads(metadata)
    if not isinstance(request, dict) or not isinstance(request.get("path"), str) or not isinstance(request.get("method"), str):
        return _reply(400, {"success": False, "error": "Invalid local API request"})
    parsed = urlsplit(request["path"])
    if parsed.scheme or parsed.netloc or parsed.path.rstrip("/") != _ALLOWED_ROUTE:
        return _reply(404, {"success": False, "error": "Unknown local API"})
    if request["method"] != "POST":
        return _reply(405, {"success": False, "error": "Method not allowed"})
    if len(body) > _max_request_bytes:
        return _reply(413, {"success": False, "error": "Browser request exceeds 64 MiB. Use the desktop application for this configuration."})
    if mounted is not None and not isinstance(mounted, str):
        return _reply(400, {"success": False, "error": "Invalid mounted file path"})

    origin = urlsplit(_origin or "http://localhost")
    scheme, host = origin.scheme or "http", origin.hostname or "localhost"
    headers = [(b"host", (origin.netloc or host).encode("latin-1"))]
    for k, v in request.get("headers") or ():
        if str(k).lower() not in _STRIP_REQ:
            headers.append((str(k).lower().encode("latin-1"), str(v).encode("latin-1")))
    headers.append((b"content-length", str(len(body)).encode("latin-1")))

    scope = {
        "type": "http", "asgi": {"version": "3.0", "spec_version": "2.3"}, "http_version": "1.1",
        "method": "POST", "scheme": scheme, "path": parsed.path, "raw_path": parsed.path.encode("latin-1"),
        "query_string": parsed.query.encode("latin-1"), "root_path": "", "headers": headers,
        "client": ("192.0.2.1", 0), "server": (host, origin.port or (443 if scheme == "https" else 80)),
    }
    if mounted:
        scope["fwmigrate.browser_mount"] = mounted
        scope["fwmigrate.browser_form"] = request.get("form") if isinstance(request.get("form"), dict) else {}

    sent, status, out_headers, declared, exceeded = False, 500, [], None, None
    payload = bytearray()

    async def receive():
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    async def send(message):
        nonlocal status, out_headers, declared, exceeded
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
                exceeded = declared
        elif message["type"] == "http.response.body" and exceeded is None:
            chunk = message.get("body") or b""
            if chunk:
                if len(payload) + len(chunk) > _max_response_bytes:
                    exceeded = declared or (len(payload) + len(chunk))
                    payload.clear()
                else:
                    payload.extend(chunk)

    await _app(scope, receive, send)
    if exceeded is not None:
        return _reply(413, {
            "success": False, "error_code": "browser_response_limit", "response_bytes": exceeded,
            "error": f"Local response exceeds 48 MiB during local operation ({exceeded / _MIB:.1f} MiB). Use the desktop application for this configuration.",
        })
    return status, json.dumps(out_headers), bytes(payload)
