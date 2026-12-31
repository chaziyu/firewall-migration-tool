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
_STRIPPED_REQUEST_HEADERS = frozenset({"host", "cookie", "content-length", "authorization"})
_STRIPPED_RESPONSE_HEADERS = frozenset({
    "set-cookie",
    "content-length",
    "content-encoding",
    "transfer-encoding",
    "connection",
})
_MIB = 1024 * 1024


def initialize() -> str:
    """Lazily construct the FastAPI sanitizer app sharing WSGI runtime state."""
    global _app, _origin, _max_request_bytes, _max_response_bytes
    if _app is not None:
        return json.dumps({"asgiInitMs": 0, "reused": True})
    started = perf_counter()
    import wsgi_adapter
    from fwmigrate.web_api.sanitizer_asgi import create_sanitizer_app

    flask_app, origin, max_req, max_resp = wsgi_adapter.shared_context()
    _origin = origin
    _max_request_bytes = max_req
    _max_response_bytes = max_resp
    _app = create_sanitizer_app(flask_app, get_session_id=wsgi_adapter.get_session_id)
    elapsed_ms = round((perf_counter() - started) * 1000)
    return json.dumps({"asgiInitMs": elapsed_ms, "reused": False})


def _reply(status: int, payload: dict, *, extra_headers: list[list[str]] | None = None):
    headers = [
        ["Content-Type", "application/json"],
        ["Cache-Control", "no-store"],
        ["X-FMT-Dispatch", "asgi"],
    ]
    if extra_headers:
        headers.extend(extra_headers)
    return status, json.dumps(headers), json.dumps(payload).encode("utf-8")


def _response_limit_reply(size_bytes: int):
    return _reply(
        413,
        {
            "success": False,
            "error": (
                "Local response exceeds 48 MiB during local operation "
                f"({size_bytes / _MIB:.1f} MiB). Use the desktop application for this configuration."
            ),
            "error_code": "browser_response_limit",
            "response_bytes": size_bytes,
        },
    )


async def dispatch(metadata: str, body: bytes, progress=None):
    """Dispatch a single exact POST /api/source/sanitize request directly to FastAPI."""
    del progress
    if _app is None:
        initialize()
    request = json.loads(metadata)
    if (
        not isinstance(request, dict)
        or not isinstance(request.get("path"), str)
        or not isinstance(request.get("method"), str)
    ):
        return _reply(400, {"success": False, "error": "Invalid local API request"})

    raw_path = request["path"]
    parsed = urlsplit(raw_path)
    if parsed.scheme or parsed.netloc or parsed.path.rstrip("/") != _ALLOWED_ROUTE:
        return _reply(404, {"success": False, "error": "Unknown local API"})
    if request["method"] != "POST":
        return _reply(405, {"success": False, "error": "Method not allowed"})
    if len(body) > _max_request_bytes:
        return _reply(
            413,
            {
                "success": False,
                "error": "Browser request exceeds 64 MiB. Use the desktop application for this configuration.",
            },
        )

    origin_parts = urlsplit(_origin or "http://localhost")
    scheme = origin_parts.scheme or "http"
    host = origin_parts.hostname or "localhost"
    port = origin_parts.port or (443 if scheme == "https" else 80)
    host_header = origin_parts.netloc or host

    headers: list[tuple[bytes, bytes]] = [(b"host", host_header.encode("latin-1"))]
    for key, value in request.get("headers") or ():
        lowered = str(key).lower()
        if lowered in _STRIPPED_REQUEST_HEADERS:
            continue
        headers.append((lowered.encode("latin-1"), str(value).encode("latin-1")))
    headers.append((b"content-length", str(len(body)).encode("latin-1")))

    scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": scheme,
        "path": parsed.path,
        "raw_path": parsed.path.encode("latin-1"),
        "query_string": parsed.query.encode("latin-1"),
        "root_path": "",
        "headers": headers,
        "client": ("192.0.2.1", 0),
        "server": (host, port),
    }

    body_sent = False
    response_status = 500
    response_headers: list[list[str]] = []
    declared_length: int | None = None
    payload = bytearray()
    exceeded_size: int | None = None

    async def receive():
        nonlocal body_sent
        if not body_sent:
            body_sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    async def send(message):
        nonlocal response_status, response_headers, declared_length, exceeded_size
        msg_type = message.get("type")
        if msg_type == "http.response.start":
            response_status = int(message.get("status", 500))
            outgoing: list[list[str]] = []
            for raw_k, raw_v in message.get("headers") or ():
                k = raw_k.decode("latin-1")
                v = raw_v.decode("latin-1")
                lowered = k.lower()
                if lowered == "content-length":
                    try:
                        declared_length = int(v)
                    except ValueError:
                        declared_length = None
                if lowered in _STRIPPED_RESPONSE_HEADERS:
                    continue
                outgoing.append([k, v])
            if declared_length is not None and declared_length > _max_response_bytes:
                exceeded_size = declared_length
            response_headers = outgoing
        elif msg_type == "http.response.body":
            if exceeded_size is not None:
                return
            chunk = message.get("body") or b""
            if not chunk:
                return
            if len(payload) + len(chunk) > _max_response_bytes:
                exceeded_size = declared_length or (len(payload) + len(chunk))
                payload.clear()
                return
            payload.extend(chunk)

    await _app(scope, receive, send)
    if exceeded_size is not None:
        return _response_limit_reply(exceeded_size)
    return response_status, json.dumps(response_headers), bytes(payload)
