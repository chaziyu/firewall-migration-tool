"""In-memory WSGI transport for one browser tab; never opens a listening socket."""
import gc
import json
import os
from time import perf_counter
from urllib.parse import urlsplit

_client = None
_origin = None

# Browser-only conservative retention budgets, not a process memory limit.
MIB = 1024 * 1024
from fwmigrate.collection.source_limits import DEFAULT_CONFIG_MIB, DEFAULT_TSF_MIB

MAX_SOURCE_BYTES = DEFAULT_CONFIG_MIB * MIB
MAX_REQUEST_BYTES = 64 * MIB
MAX_RESPONSE_BYTES = 48 * MIB


def initialize(origin, *, wasm_enabled=True, wasm_modules='[]', export_formats='["text", "excel"]'):
    global _client, _origin
    if not wasm_enabled:
        raise RuntimeError("Static Web requires compiled WASM extensions.")
    started = perf_counter()
    from fwmigrate.native_runtime import configure_wasm_extensions
    configure_wasm_extensions(json.loads(wasm_modules))
    configured = perf_counter()
    from fwmigrate.web import create_app
    imported = perf_counter()

    _origin = origin
    app = create_app({
        "WEB_MODE": "public",
        "BROWSER_RUNTIME": True,
        "TSF_EXPORT_FORMATS": json.loads(export_formats),
        "ALLOWED_HOSTS": [urlsplit(origin).hostname],
        "API_RATE_LIMIT_PER_MINUTE": 300,
        "MAX_CONCURRENT_REQUESTS": 1,
        "MAX_CONCURRENT_EXPORTS": 1,
        "TSF_MAX_ZIP_MB": DEFAULT_TSF_MIB,
        "TSF_SESSIONS_DIR": "/tmp/fwmigrate-browser-tsf",
        "MAX_CONCURRENT_TSF_JOBS": 1,
        "MAX_UPLOAD_MB": MAX_SOURCE_BYTES // MIB,
        "MAX_SOURCE_BYTES": MAX_SOURCE_BYTES,
        "MAX_CONTENT_LENGTH": MAX_REQUEST_BYTES,
        "ANALYSIS_CACHE_MAX_ENTRIES": 4,
        "ANALYSIS_CACHE_MAX_BYTES": 128 * MIB,
        "SEALED_SOURCE_MAX_BYTES": 32 * MIB,
        "ANALYSIS_CACHE_MAX_CONCURRENT_LOADS": 1,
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

    from migration_transport import install
    install(app)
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
    """Clear tab-local analysis, source, and migration caches without touching server auth."""
    app = _client.application
    coordinator = app.extensions.get("source_session_coordinator")
    if coordinator is not None:
        coordinator.clear_all()
    else:
        for key in ("analysis_cache", "sealed_source_store", "source_session_store"):
            store = app.extensions.get(key)
            if store is not None:
                store.clear()
    backup = app.extensions.get("fmc_backup_workspace")
    if backup is not None:
        backup.clear()
    tsf_cleanup = app.extensions.get("tsf_cleanup_all")
    if callable(tsf_cleanup):
        tsf_cleanup()
    migration_store = app.extensions.get("browser_migration_store")
    if migration_store is not None:
        migration_store.clear()
    gc.collect()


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


def dispatch(metadata, body, mounted=None, progress=None):
    request = json.loads(metadata)
    path = request["path"]
    parsed = urlsplit(path)
    if parsed.scheme or parsed.netloc or not parsed.path.startswith("/api/"):
        return reply(404, {"success": False, "error": "Unknown local API"})
    route = parsed.path.rstrip("/")
    # Only offline operations are supported; TSF runs inline in the worker.
    # Snapshot import is offline and intentionally retained.
    if (route.startswith(("/api/chat", "/api/update"))
            or route in {"/api/source/exposure-probe", "/api/collection/test",
                         "/api/collection/discover", "/api/collection/collect"}):
        return reply(403, {"success": False, "ok": False,
                           "error": "This function requires the desktop or server runtime."})
    if request["method"] == "POST" and route == "/api/session/reset":
        _reset_workspace_caches()
        return reply(200, {"success": True})
    if len(body) > MAX_REQUEST_BYTES:
        return reply(413, {"success": False, "error": "Browser request exceeds 64 MiB. Use the desktop application for this configuration."})
    if request["method"] == "POST" and (
        route.endswith(("/prepare", "/approve", "/build")) or route == "/api/migrate"
    ):
        # Drop only recomputable presentation/index caches, not source evidence,
        # core models, session authorization, or signed migration state.
        cache = _client.application.extensions.get("analysis_cache")
        if cache is not None:
            cache.release_derived()
        gc.collect()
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
                            base_url=_origin, environ_overrides=environ, buffered=True)
    try:
        payload = response.get_data()
        if len(payload) > MAX_RESPONSE_BYTES:
            # Report only a fixed operation class and byte count, never config data.
            operation = ("migration approval" if route.endswith("/approve") else
                         "migration generation" if route == "/api/migrate" or route.endswith("/build") else
                         "migration result page" if route == "/api/migration/browser-artifact-page" else
                         "migration preparation" if route.endswith("/prepare") else "local operation")
            return reply(413, {"success": False, "error":
                               f"Local response exceeds 48 MiB during {operation} "
                               f"({len(payload) / MIB:.1f} MiB). Use the desktop application for this configuration.",
                               "error_code": "browser_response_limit", "response_bytes": len(payload)})
        outgoing = [(key, value) for key, value in response.headers
                    if key.lower() not in {"set-cookie", "content-length", "content-encoding",
                                           "transfer-encoding", "connection"}]
        return response.status_code, json.dumps(outgoing), payload
    finally:
        response.close()
