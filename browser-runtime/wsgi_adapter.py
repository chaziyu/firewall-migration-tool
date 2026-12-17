"""In-memory WSGI transport for one browser tab; never opens a listening socket."""
import json
import os
from urllib.parse import urlsplit

_client = None
_origin = None


def initialize(origin):
    global _client, _origin
    os.environ["FWMIGRATE_NATIVE_MODE"] = "off"
    from fwmigrate.web import create_app

    _origin = origin
    app = create_app({
        "WEB_MODE": "public",
        "ALLOWED_HOSTS": [urlsplit(origin).hostname],
        "REQUIRE_WEB_AUTH": False,
        "API_RATE_LIMIT_PER_MINUTE": 300,
        "MAX_CONCURRENT_REQUESTS": 1,
        "MAX_CONCURRENT_EXPORTS": 1,
        "TSF_MAX_ZIP_MB": 1,
    })
    # Cookie jar is private to this Python worker, not exposed to the browser.
    _client = app.test_client(use_cookies=True)


def reply(status, payload):
    return status, json.dumps([["Content-Type", "application/json"],
                               ["Cache-Control", "no-store"]]), json.dumps(payload).encode()


def dispatch(metadata, body):
    request = json.loads(metadata)
    path = request["path"]
    parsed = urlsplit(path)
    if parsed.scheme or parsed.netloc or not parsed.path.startswith("/api/"):
        return reply(404, {"success": False, "error": "Unknown local API"})
    route = parsed.path.rstrip("/")
    # Only offline operations are supported. TSF ingestion starts OS threads.
    # Snapshot import is offline and intentionally retained.
    if (route.startswith(("/api/chat", "/api/update", "/api/tsf"))
            or route in {"/api/source/exposure-probe", "/api/collection/test",
                         "/api/collection/discover", "/api/collection/collect"}):
        return reply(403, {"success": False, "ok": False,
                           "error": "This function requires the desktop or server runtime."})
    if len(body) > 105 * 1024 * 1024:
        return reply(413, {"success": False, "error": "Local upload exceeds the limit."})
    headers = [(key, value) for key, value in request["headers"]
               if key.lower() not in {"host", "cookie", "content-length", "authorization"}]
    response = _client.open(path, method=request["method"], data=body, headers=headers,
                            base_url=_origin, environ_overrides={"REMOTE_ADDR": "192.0.2.1"},
                            buffered=True)
    try:
        payload = response.get_data()
        outgoing = [(key, value) for key, value in response.headers
                    if key.lower() not in {"set-cookie", "content-length", "content-encoding",
                                           "transfer-encoding", "connection"}]
        if route == "/api/capabilities" and response.status_code == 200:
            capabilities = json.loads(payload)
            capabilities["tsf_enabled"] = False
            capabilities["live_device_access"] = False
            payload = json.dumps(capabilities).encode()
        return response.status_code, json.dumps(outgoing), payload
    finally:
        response.close()
