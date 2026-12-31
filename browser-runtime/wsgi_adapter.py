"""In-memory WSGI transport for one browser tab; never opens a listening socket."""
import gc
import json
import os
from time import perf_counter
from urllib.parse import urlsplit

_client = None
_origin = None

# Browser-only conservative retention budgets, not a process memory limit.
from fwmigrate.collection.source_limits import DEFAULT_CONFIG_MIB, MIB

MAX_SOURCE_BYTES = DEFAULT_CONFIG_MIB * MIB
MAX_REQUEST_BYTES = 64 * MIB
MAX_RESPONSE_BYTES = 48 * MIB


def initialize(origin, *, wasm_enabled=True, wasm_modules='[]', export_formats=None):
    global _client, _origin
    if not wasm_enabled:
        raise RuntimeError("Static Web requires compiled WASM extensions.")
    started = perf_counter()
    from fwmigrate.native_runtime import configure_wasm_extensions
    from fwmigrate.runtime_config import SUPPORTED_EXPORT_FORMATS
    configure_wasm_extensions(json.loads(wasm_modules))
    configured = perf_counter()
    from fwmigrate.web import create_app
    imported = perf_counter()

    _origin = origin
    resolved_formats = list(SUPPORTED_EXPORT_FORMATS) if export_formats is None else json.loads(export_formats)
    app = create_app({
        "WEB_MODE": "public",
        "BROWSER_RUNTIME": True,
        "ALLOWED_HOSTS": [urlsplit(origin).hostname],
        "WORKSPACE_ROOT": "/tmp/fwmigrate-browser",
        "TSF_EXPORT_FORMATS": resolved_formats,
        "MAX_CONTENT_LENGTH": MAX_REQUEST_BYTES,
    })
    app_created = perf_counter()
    from flask import request
    from werkzeug.datastructures import FileStorage, MultiDict

    @app.before_request
    def mounted_preview():
        mounted = request.environ.get("fwmigrate.browser_mount")
        if mounted and request.path == "/api/preview":
            form = request.environ["fwmigrate.browser_form"]
            if os.stat(mounted).st_size > MAX_SOURCE_BYTES:
                return {"success": False, "error": "Source exceeds the upload size limit."}, 413
            request.__dict__["form"] = MultiDict({k: v for k, v in form.items() if k != "filename"})
            request.__dict__["files"] = MultiDict({"file": FileStorage(
                stream=open(mounted, "rb"), filename=form.get("filename", "configuration"))})

    # Cookie jar is private to this Python worker, not exposed to the browser.
    _client = app.test_client(use_cookies=True)
    finished = perf_counter()
    return json.dumps({
        "nativeConfigurationMs": round((configured - started) * 1000),
        "backendImportMs": round((imported - configured) * 1000),
        "flaskCreationMs": round((app_created - imported) * 1000),
        "transportSetupMs": round((finished - app_created) * 1000),
    })


def complete_wasm_package(modules, loaded):
    from fwmigrate.native_runtime import complete_wasm_package as complete, load_extension

    names = json.loads(modules)
    complete(names, loaded=loaded)
    if not loaded:
        raise RuntimeError(f"Required WASM package failed to load: {', '.join(names)}")
    for name in names:
        if load_extension(name) is None:
            raise ImportError(f"Required WASM extension unavailable: {name}")


def reply(status, payload):
    return status, json.dumps([["Content-Type", "application/json"],
                               ["Cache-Control", "no-store"]]), json.dumps(payload).encode()


def _reset_workspace_caches():
    """Clear tab-local analysis, source, and conversion caches without touching server auth."""
    from fwmigrate.web import clear_app_temporary_state

    clear_app_temporary_state(_client.application)
    gc.collect()


def shared_context():
    """Expose trusted shared Flask app state to the PoC ASGI adapter."""
    if _client is None or _origin is None:
        raise RuntimeError("WSGI adapter is not initialized.")
    return _client.application, _origin, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES


def get_session_id():
    """Read or initialize the private worker-local source session ID."""
    if _client is None:
        return None
    import secrets
    from fwmigrate.web_support.request_source import _SOURCE_SESSION_KEY

    app = _client.application
    cookie_name = app.config.get("SESSION_COOKIE_NAME", "session")
    domain = urlsplit(_origin or "http://localhost").hostname or "localhost"
    serializer = app.session_interface.get_signing_serializer(app)
    cookie = _client.get_cookie(cookie_name, domain=domain)
    if cookie is not None and cookie.value and serializer is not None:
        try:
            data = serializer.loads(cookie.value)
            value = data.get(_SOURCE_SESSION_KEY) if isinstance(data, dict) else None
            if isinstance(value, str) and value:
                return value
        except Exception:
            pass
    if serializer is None:
        return None
    session_id = secrets.token_urlsafe(32)
    signed = serializer.dumps({_SOURCE_SESSION_KEY: session_id})
    _client.set_cookie(cookie_name, signed, domain=domain, path="/", httponly=True)
    return session_id


def active_archive_path():
    workspace = _client.application.extensions.get('fmc_backup_workspace')
    return workspace.active_path() if workspace else None


def finish_archive_request():
    """Trim materialized TSF files after the response, retain immutable input mounts."""
    paths = []
    active = active_archive_path()
    if active:
        paths.append(str(active))
    sessions = _client.application.extensions.get('tsf_session_manager')
    if sessions is not None:
        for storage in sessions.archive_storages():
            storage.trim()
            paths.append(str(storage.source))
    return json.dumps(paths)


def _response_limit_reply(size_bytes):
    return reply(413, {"success": False, "error":
                       f"Local response exceeds 48 MiB during local operation "
                       f"({size_bytes / MIB:.1f} MiB). Use the desktop application for this configuration.",
                       "error_code": "browser_response_limit", "response_bytes": size_bytes})


def dispatch(metadata, body, mounted=None, progress=None):
    request = json.loads(metadata)
    if not isinstance(request, dict) or not isinstance(request.get("path"), str) or not isinstance(request.get("method"), str):
        return reply(400, {"success": False, "error": "Invalid local API request"})
    path = request["path"]
    parsed = urlsplit(path)
    if parsed.scheme or parsed.netloc or not parsed.path.startswith("/api/"):
        return reply(404, {"success": False, "error": "Unknown local API"})
    route = parsed.path.rstrip("/")
    # Only offline operations are supported; TSF runs inline in the worker.
    # Snapshot import is offline and intentionally retained.
    if (route.startswith("/api/update")
            or route in {"/api/source/exposure-probe", "/api/collection/test",
                         "/api/collection/discover", "/api/collection/collect"}):
        return reply(403, {"success": False, "ok": False,
                           "error": "This function requires the desktop or server runtime."})
    if request["method"] == "POST" and route == "/api/session/reset":
        _reset_workspace_caches()
        return reply(200, {"success": True})
    if len(body) > MAX_REQUEST_BYTES:
        return reply(413, {"success": False, "error": "Browser request exceeds 64 MiB. Use the desktop application for this configuration."})
    # Migration reviews share the bounded analysis cache. Its LRU/TTL admission
    # and workspace reset govern retention; do not evict on every request.
    headers = [(key, value) for key, value in request["headers"]
               if key.lower() not in {"host", "cookie", "content-length", "authorization"}]
    environ = {"REMOTE_ADDR": "192.0.2.1", "fwmigrate.browser_progress": progress}
    if mounted is not None and not isinstance(mounted, str):
        return reply(400, {"success": False, "error": "Invalid mounted file path"})
    if mounted:
        if request["method"] != "POST" or route not in {"/api/fmc-backup/upload", "/api/checkpoint-backup/upload", "/api/tsf/upload", "/api/preview"}:
            return reply(403, {"success": False, "error": "Unsupported mounted file operation"})
        environ["fwmigrate.browser_mount"] = mounted
        environ["fwmigrate.browser_progress"] = progress
        environ["fwmigrate.browser_form"] = request.get("form", {})
    response = _client.open(path, method=request["method"], data=body, headers=headers,
                            base_url=_origin, environ_overrides=environ, buffered=False)
    try:
        declared = response.content_length
        if declared is not None and declared > MAX_RESPONSE_BYTES:
            return _response_limit_reply(declared)
        payload = bytearray()
        for chunk in response.iter_encoded():
            if not chunk:
                continue
            if len(payload) + len(chunk) > MAX_RESPONSE_BYTES:
                return _response_limit_reply(declared or (len(payload) + len(chunk)))
            payload.extend(chunk)
        outgoing = [(key, value) for key, value in response.headers
                    if key.lower() not in {"set-cookie", "content-length", "content-encoding",
                                           "transfer-encoding", "connection"}]
        return response.status_code, json.dumps(outgoing), bytes(payload)
    finally:
        response.close()
