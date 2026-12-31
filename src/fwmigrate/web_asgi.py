"""Shared FastAPI ASGI application foundation (mirrors src/fwmigrate/web.py).

Reuses the existing host app's resolved runtime configuration, caches, session
coordinator, request controls, and TSF runtime via ``app.state`` so Static Web
never creates a second cache, session manager, or storage manager.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
import gc
import logging
import os
from pathlib import Path
import secrets
from typing import Any
from urllib.parse import urlsplit

from fastapi import APIRouter, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from fwmigrate.application.dependencies import ApplicationDependencies
from fwmigrate.application.errors import ApplicationError
from fwmigrate.infrastructure.artifact_storage import (
    ArtifactSizeLimitError,
    ArtifactStorageBusyError,
)
from fwmigrate.web_support.public_errors import map_application_error, safe_validation_message
from fwmigrate.web_support.reporting import ConfigurationDecodeError, SourceSizeError
from fwmigrate.web_support.request_controls import (
    check_request_security,
    release_request_permits,
    try_admit_request,
)
from fwmigrate.web_support.request_source import build_app_dependencies_from_app

_LOGGER = logging.getLogger(__name__)
_SECURITY_HEADERS: tuple[tuple[bytes, bytes], ...] = (
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
    (b"cache-control", b"no-store, private"),
    (b"pragma", b"no-cache"),
    (b"x-fmt-dispatch", b"asgi"),
)


from fwmigrate.web_support.asgi_transport import error_json, iter_stream_and_close  # noqa: F401

_SESSION_COOKIE_NAME = "fwmigrate_session"


def _default_frontend_dist() -> Path:
    env_dist = os.environ.get("FWMIGRATE_FRONTEND_DIST_DIR", "").strip()
    if env_dist:
        return Path(env_dist)
    return Path(__file__).resolve().parents[1] / "frontend" / "dist"


def session_id_from(request: Request) -> str | None:
    """Resolve the trusted session identity from injected getter or server-issued cookie."""
    getter = getattr(request.app.state, "get_session_id", None)
    if callable(getter):
        return getter()
    existing = getattr(request.state, "session_id", None)
    if isinstance(existing, str) and existing:
        return existing
    cookie_val = request.cookies.get(_SESSION_COOKIE_NAME)
    if isinstance(cookie_val, str) and len(cookie_val) >= 32 and cookie_val.isascii():
        request.state.session_id = cookie_val
        return cookie_val
    new_id = secrets.token_urlsafe(32)
    request.state.session_id = new_id
    request.state._set_session_cookie = True
    return new_id


def dependencies_from(request: Request) -> ApplicationDependencies:
    """Build request dependencies from the shared host state on ``app.state``."""
    return build_app_dependencies_from_app(request.app.state.host_app, use_cache=True)


def _init_standalone_state(app: FastAPI, config: dict[str, Any], get_session_id: Any) -> None:
    """Own runtime config, caches, coordinator, and request controls directly on ``app.state``."""
    import threading
    from types import SimpleNamespace

    from fwmigrate.application.dependencies import build_application_dependencies
    from fwmigrate.application.source.session import SourceSessionCoordinator
    from fwmigrate.collection import source_collectors
    from fwmigrate.collection.builtin import register_builtin_collectors
    from fwmigrate.conversion.builtin import register_builtin_conversion_pairs
    from fwmigrate.conversion.registry import conversion_pairs
    from fwmigrate.infrastructure.artifact_storage import (
        ArtifactStorageBudget,
        DEFAULT_ARTIFACT_SPOOL_THRESHOLD_BYTES,
        DEFAULT_MAX_EXPORT_ARTIFACT_BYTES,
        DEFAULT_MAX_EXPORT_ARTIFACT_STORAGE_BYTES,
    )
    from fwmigrate.infrastructure.cache import (
        AnalysisCache,
        SealedSourceStore,
        SourceSessionStore,
        cache_byte_limits_from_app,
        cache_concurrency_limit_from_app,
        cache_estimate_object_limit_from_app,
        cache_settings_from_app,
    )
    from fwmigrate.source_reporting import source_reporters
    from fwmigrate.source_reporting.builtin import register_builtin_source_reporters
    from fwmigrate.web_support.request_controls import ApiShutdownGate, IPRateLimiter
    from fwmigrate.web_support.runtime_config import resolve_app_runtime_config

    register_builtin_collectors()
    register_builtin_source_reporters()
    register_builtin_conversion_pairs()

    resolved = dict(config)
    resolved.setdefault("WEB_MODE", os.environ.get("FWMIGRATE_WEB_MODE", "public"))
    if resolved["WEB_MODE"] not in {"public", "local"}:
        raise ValueError("WEB_MODE must be 'public' or 'local'")
    resolved.setdefault("ALLOWED_HOSTS", ["localhost", "127.0.0.1", "::1"])
    resolved.setdefault("FRONTEND_DIST_DIR", str(_default_frontend_dist()))
    resolved.update(resolve_app_runtime_config(resolved))
    resolved.setdefault("MAX_EXPORT_ARTIFACT_BYTES", DEFAULT_MAX_EXPORT_ARTIFACT_BYTES)
    resolved.setdefault("MAX_EXPORT_ARTIFACT_STORAGE_BYTES", DEFAULT_MAX_EXPORT_ARTIFACT_STORAGE_BYTES)
    resolved.setdefault("EXPORT_ARTIFACT_SPOOL_THRESHOLD_BYTES", DEFAULT_ARTIFACT_SPOOL_THRESHOLD_BYTES)

    from fwmigrate.analysis.maintenance import catalog_snapshot

    catalog_snapshot.configure(
        storage_dir=resolved.get("WORKSPACE_ROOT"),
        browser=bool(resolved.get("BROWSER_RUNTIME", False)),
        online=bool(resolved.get("LIFECYCLE_CATALOG_ONLINE", not resolved.get("TESTING", False))),
    )

    holder = SimpleNamespace(config=resolved)
    cache_max, cache_ttl = cache_settings_from_app(holder)
    analysis_max_bytes, source_max_bytes = cache_byte_limits_from_app(holder)
    max_concurrent_loads = cache_concurrency_limit_from_app(holder)
    max_estimate_objects = cache_estimate_object_limit_from_app(holder)
    analysis_cache = AnalysisCache(
        max_entries=cache_max,
        max_bytes=analysis_max_bytes,
        ttl_seconds=cache_ttl,
        max_concurrent_loads=max_concurrent_loads,
        max_estimate_objects=max_estimate_objects,
    )
    sealed_store = SealedSourceStore(
        max_entries=cache_max,
        max_bytes=source_max_bytes,
        ttl_seconds=cache_ttl,
    )
    session_store = SourceSessionStore(ttl_seconds=cache_ttl)
    coordinator = SourceSessionCoordinator(
        analysis_cache=analysis_cache,
        sealed_source_store=sealed_store,
        source_session_store=session_store,
    )
    controls = {
        "rate_limiter": IPRateLimiter(limit=resolved["API_RATE_LIMIT_PER_MINUTE"]),
        "semaphore": threading.BoundedSemaphore(resolved["MAX_CONCURRENT_REQUESTS"]),
        "exports": threading.BoundedSemaphore(resolved["MAX_CONCURRENT_EXPORTS"]),
        "shutdown_gate": ApiShutdownGate(),
    }
    extensions: dict[str, Any] = {
        "analysis_cache": analysis_cache,
        "sealed_source_store": sealed_store,
        "source_session_store": session_store,
        "source_session_coordinator": coordinator,
        "request_controls": controls,
        "artifact_storage_budget": ArtifactStorageBudget(
            max_artifact_bytes=int(resolved["MAX_EXPORT_ARTIFACT_BYTES"]),
            max_total_bytes=int(resolved["MAX_EXPORT_ARTIFACT_STORAGE_BYTES"]),
        ),
        "application_dependencies": build_application_dependencies(
            source_reporters=source_reporters,
            source_collectors=resolved.get("SOURCE_COLLECTOR_REGISTRY") or source_collectors,
            conversion_pairs=conversion_pairs,
            analysis_cache=analysis_cache,
            sealed_source_store=sealed_store,
            source_session_store=session_store,
            session_coordinator=coordinator,
            max_source_bytes=resolved["MAX_SOURCE_BYTES"],
        ),
    }
    host = SimpleNamespace(config=resolved, extensions=extensions)
    app.state.host_app = host
    app.state.config = resolved
    app.state.controls = controls
    app.state.tsf_bridge = _create_tsf_bridge(host)
    app.state.get_session_id = get_session_id


def _create_tsf_bridge(host: Any) -> dict[str, Any]:
    """Create lazy standalone TSF state shared by all /api/tsf/* FastAPI routes."""
    import atexit
    import threading
    from contextlib import ExitStack

    from fwmigrate.application.errors import AccessDeniedError, SourceLimitError

    browser = bool(host.config.get("BROWSER_RUNTIME"))
    lock = threading.Lock()
    job_tracker = sessions = log_service = ingestion = None
    job_owners: dict[str, str] = {}
    session_owners: dict[str, str] = {}
    session_info: dict[str, dict[str, Any]] = {}
    scan_owners: dict[str, str] = {}

    def _on_deleted(sid: str) -> None:
        session_owners.pop(sid, None)
        session_info.pop(sid, None)
        if log_service is not None:
            log_service.drop_session_scans(sid)

    def _on_cleanup() -> None:
        job_owners.clear()
        session_owners.clear()
        session_info.clear()
        scan_owners.clear()
        if browser and job_tracker is not None:
            job_tracker.jobs.clear()
        if log_service is not None:
            log_service.clear()

    def ensure_initialized() -> None:
        nonlocal job_tracker, sessions, log_service, ingestion
        if sessions is not None:
            return
        from fwmigrate.application.tsf import TsfIngestionService, TsfJobTracker, TsfLogService, TsfSessionManager

        job_tracker = TsfJobTracker(lock=lock)
        sessions = TsfSessionManager(
            sessions_root_provider=lambda: host.config.get("TSF_SESSIONS_DIR"),
            lock=lock,
            on_session_deleted=_on_deleted,
            on_cleanup_all=_on_cleanup,
        )
        log_service = TsfLogService(sessions, lock=lock)
        ingestion = TsfIngestionService(
            sessions,
            job_tracker,
            max_concurrent_jobs=int(host.config["MAX_CONCURRENT_TSF_JOBS"]),
            threaded=(host.config["EXECUTION_MODE"] == "threaded"),
            parallel_search=bool(host.config["PARALLEL_PROCESSING"]),
            extraction_limits=host.config["TSF_EXTRACTION_LIMITS"],
        )
        host.extensions["tsf_jobs"] = job_tracker.jobs
        host.extensions["tsf_job_tracker"] = job_tracker
        host.extensions["tsf_session_manager"] = sessions
        host.extensions["tsf_jobs_lock"] = lock
        host.extensions["tsf_active_sessions"] = sessions.active_sessions
        host.extensions["tsf_log_scans"] = log_service.log_scans
        host.extensions["tsf_cleanup_all"] = sessions.cleanup_all
        atexit.register(sessions.cleanup_all)

    def start_upload(filename, *, owner, mounted_path=None, stream=None, progress=None):
        ensure_initialized()
        from fwmigrate.application.tsf.ingestion import TsfBusyError

        extract_budget = None
        max_active = host.config.get("TSF_MAX_ACTIVE_SESSIONS")
        retained_budget = host.config.get("TSF_RETAINED_BYTES_BUDGET")
        if max_active is not None or retained_budget is not None:
            sessions.prune_missing_sessions()
            if max_active is not None and len(sessions.active_sessions) >= int(max_active):
                raise TsfBusyError("Close an existing TSF archive before opening another.")
            if retained_budget is not None:
                remaining = int(retained_budget) - sessions.retained_bytes()
                if remaining <= 0:
                    raise SourceLimitError("TSF extraction budget exhausted. Close an archive first.")
                extract_budget = min(int(host.config["TSF_MAX_EXTRACT_BYTES"]), remaining)
        payload = ingestion.start_upload(
            filename=filename, stream=stream, mounted_path=mounted_path, progress=progress,
            extract_budget=extract_budget,
            max_zip_mb=int(host.config["TSF_MAX_ZIP_MB"]),
            ttl_hours=float(host.config.get("TSF_SESSION_TTL_HOURS", 6)),
        )
        if owner and payload.get("job_id"):
            with lock:
                job_owners[payload["job_id"]] = owner
        if browser:
            prog = job_tracker.get_job(payload["job_id"])
            sid = prog.get("session_id")
            if sid:
                with lock:
                    session_owners[sid] = owner
                    session_info[sid] = {"filename": prog.get("filename"), "skipped_count": prog.get("skipped_count", 0)}
                sessions.set_owner(sid, owner)
        return payload

    def resolve_download(session_id: str, path: str, *, caller: str | None):
        ensure_initialized()
        if session_id:
            with lock:
                owner = session_owners.get(session_id)
            if owner is not None and owner != caller:
                raise AccessDeniedError("Access denied for this TSF session.")
            sessions.touch_session(session_id, owner=owner)
        readers = ExitStack()
        try:
            if session_id:
                readers.enter_context(sessions.pin_session(session_id))
            resolved, download_name = sessions.resolve_download_file(session_id, path)
            return resolved, download_name, readers
        except BaseException:
            readers.close()
            raise

    def context():
        ensure_initialized()
        return {
            "lock": lock,
            "job_tracker": job_tracker,
            "sessions": sessions,
            "log_service": log_service,
            "job_owners": job_owners,
            "session_owners": session_owners,
            "session_info": session_info,
            "scan_owners": scan_owners,
        }

    return {
        "ensure_initialized": ensure_initialized,
        "start_upload": start_upload,
        "resolve_download": resolve_download,
        "context": context,
    }


def clear_temporary_state(host: Any) -> None:
    """Release all session-scoped caches and temporary resources."""
    if host is None:
        return
    coordinator = host.extensions.get("source_session_coordinator")
    if coordinator is not None:
        coordinator.clear_all()
    else:
        for key in ("analysis_cache", "sealed_source_store", "source_session_store"):
            store = host.extensions.get(key)
            if store is not None:
                store.clear()
    workspace = host.extensions.get("fmc_backup_workspace")
    if workspace is not None:
        workspace.clear()
    engine = host.extensions.get("conversion_engine")
    if engine is not None:
        engine.clear_all()
    cleanup = host.extensions.get("tsf_cleanup_all")
    if callable(cleanup):
        cleanup()


def clear_owner_state(host: Any, owner_id: str) -> None:
    """Release temporary resources owned by a single session identity."""
    if host is None or not owner_id:
        return
    coordinator = host.extensions.get("source_session_coordinator")
    if coordinator is not None:
        coordinator.reset_session(owner_id)
    engine = host.extensions.get("conversion_engine")
    if engine is not None:
        engine.clear_session(owner_id)
    workspace = host.extensions.get("fmc_backup_workspace")
    if workspace is not None:
        workspace.clear_owner(owner_id)
    tsf_manager = host.extensions.get("tsf_session_manager")
    if tsf_manager is not None:
        tsf_manager.clear_owner(owner_id)


def recover_app_orphans(host: Any) -> None:
    """Clean up orphaned temporary files from previous crashed runs."""
    if host is None:
        return
    from fwmigrate.application.source.cisco_ftd.fmc.backup.workspace import cleanup_stale_upload_dirs
    from fwmigrate.web_support.update_service import cleanup_update_staging

    ttl_hours = float(host.config.get("TSF_SESSION_TTL_HOURS", 6)) if hasattr(host, "config") else 6.0
    tsf_manager = host.extensions.get("tsf_session_manager") if hasattr(host, "extensions") else None
    if tsf_manager is not None and hasattr(tsf_manager, "recover_orphans"):
        tsf_manager.recover_orphans(max_age_hours=ttl_hours)
    cleanup_stale_upload_dirs(max_age_seconds=0)
    cleanup_update_staging()


def sweep_expired_workspaces(host: Any) -> None:
    """Reclaim idle/expired source, conversion, FMC, and TSF workspaces."""
    if host is None:
        return
    coordinator = host.extensions.get("source_session_coordinator")
    if coordinator is not None and hasattr(coordinator, "sweep_expired"):
        coordinator.sweep_expired()
    engine = host.extensions.get("conversion_engine")
    conv_cache = getattr(engine, "cache", None)
    if conv_cache is not None and hasattr(conv_cache, "sweep_expired"):
        conv_cache.sweep_expired()
    workspace = host.extensions.get("fmc_backup_workspace")
    if workspace is not None and hasattr(workspace, "sweep_expired"):
        workspace.sweep_expired()
    tsf_manager = host.extensions.get("tsf_session_manager")
    if tsf_manager is not None and hasattr(tsf_manager, "sweep_expired"):
        tsf_manager.sweep_expired()


def touch_temporary_state(host: Any, owner_id: str | None) -> bool:
    """Refresh idle deadlines for live resources owned by ``owner_id``."""
    if host is None or not owner_id:
        return False
    touched = False
    coordinator = host.extensions.get("source_session_coordinator")
    if coordinator is not None and hasattr(coordinator, "touch_session"):
        touched = bool(coordinator.touch_session(owner_id)) or touched
    engine = host.extensions.get("conversion_engine")
    conv_cache = getattr(engine, "cache", None)
    if conv_cache is not None and hasattr(conv_cache, "touch_session"):
        touched = bool(conv_cache.touch_session(owner_id)) or touched
    workspace = host.extensions.get("fmc_backup_workspace")
    if workspace is not None and hasattr(workspace, "touch"):
        touched = bool(workspace.touch(owner_id)) or touched
    tsf_manager = host.extensions.get("tsf_session_manager")
    if tsf_manager is not None and hasattr(tsf_manager, "touch_owner"):
        touched = bool(tsf_manager.touch_owner(owner_id)) or touched
    return touched


def _bind_shared_state(app: FastAPI, host_app: Any, get_session_id: Any) -> None:
    """Bind shared host runtime objects onto ``app.state`` without duplicating stores."""
    app.state.host_app = host_app
    app.state.config = host_app.config
    app.state.controls = host_app.extensions.get("request_controls")
    app.state.tsf_bridge = host_app.extensions.get("tsf_asgi_bridge")
    app.state.get_session_id = get_session_id


class _SecurityAndAdmissionMiddleware:
    """Thin raw ASGI middleware enforcing shared host/origin, admission, and security headers."""

    def __init__(self, app: Any, fastapi_app: FastAPI) -> None:
        self.app = app
        self._state = fastapi_app.state

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def _send_with_headers(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                raw = list(message.get("headers") or ())
                existing = {k.lower() for k, _ in raw}
                raw.extend((k, v) for k, v in _SECURITY_HEADERS if k not in existing)
                req_state = scope.get("state")
                if (
                    isinstance(req_state, dict)
                    and req_state.get("_set_session_cookie")
                    and req_state.get("session_id")
                    and not self._state.config.get("BROWSER_RUNTIME", False)
                ):
                    sid = req_state["session_id"]
                    secure = "; Secure" if scope.get("scheme") == "https" else ""
                    cookie = f"{_SESSION_COOKIE_NAME}={sid}; Path=/; HttpOnly; SameSite=Lax{secure}"
                    raw.append((b"set-cookie", cookie.encode("latin-1")))
                message = {**message, "headers": raw}
            await send(message)

        req_headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers") or ()}
        host_header = req_headers.get("host", "")
        remote_addr = scope["client"][0] if scope.get("client") else None
        config = self._state.config
        denied = check_request_security(
            remote_addr=remote_addr,
            hostname=urlsplit("//" + host_header).hostname,
            path=scope["path"],
            method=scope["method"],
            host_url=f"{scope.get('scheme', 'http')}://{host_header}/",
            origin=req_headers.get("origin"),
            sec_fetch_site=req_headers.get("sec-fetch-site"),
            browser_runtime=bool(config.get("BROWSER_RUNTIME", False)),
            web_mode=config.get("WEB_MODE", "public"),
            allowed_hosts=config.get("ALLOWED_HOSTS", ["localhost", "127.0.0.1", "::1"]),
            allow_dev_origins=bool(config.get("ALLOW_DEV_ORIGINS", False)),
        )
        if denied is not None:
            await error_json(denied[0], str(denied[1]["error"]))(scope, receive, _send_with_headers)
            return

        controls = self._state.controls
        shutdown_ok = processing_ok = False
        if controls is not None:
            shutdown_ok, processing_ok, rejection = try_admit_request(
                controls, remote_addr=remote_addr, method=scope["method"], path=scope["path"],
            )
            if rejection is not None:
                status, body, extra = rejection
                await error_json(status, str(body["error"]), error_code=str(body.get("error_code")), headers=extra)(
                    scope, receive, _send_with_headers,
                )
                return
        try:
            await self.app(scope, receive, _send_with_headers)
        finally:
            if controls is not None:
                release_request_permits(controls, shutdown_ok, processing_ok)


def _register_exception_handlers(app: FastAPI) -> None:
    @app.exception_handler(RequestValidationError)
    async def _validation_error(_req: Request, _exc: RequestValidationError) -> JSONResponse:
        return error_json(400, "Invalid request")

    @app.exception_handler(StarletteHTTPException)
    async def _http_error(_req: Request, exc: StarletteHTTPException) -> JSONResponse:
        msg = "Method not allowed" if exc.status_code == 405 else "Not found" if exc.status_code == 404 else "Invalid request"
        return error_json(exc.status_code, msg)

    @app.exception_handler(ApplicationError)
    async def _app_error(_req: Request, exc: ApplicationError) -> JSONResponse:
        status, code, msg = map_application_error(exc)
        return error_json(status, msg, error_code=code)

    @app.exception_handler(ConfigurationDecodeError)
    async def _decode_error(_req: Request, _exc: ConfigurationDecodeError) -> JSONResponse:
        return error_json(400, "Configuration file is not valid UTF-8.")

    @app.exception_handler(SourceSizeError)
    async def _size_error(_req: Request, exc: SourceSizeError) -> JSONResponse:
        return error_json(413, safe_validation_message(exc, "Source exceeds the configured size limit."), error_code="resource_limit")

    @app.exception_handler(ArtifactStorageBusyError)
    async def _storage_busy(_req: Request, _exc: ArtifactStorageBusyError) -> JSONResponse:
        return error_json(429, "Export storage is busy. Please retry.", error_code="export_storage_busy")

    @app.exception_handler(ArtifactSizeLimitError)
    async def _artifact_limit(_req: Request, _exc: ArtifactSizeLimitError) -> JSONResponse:
        return error_json(413, "Export exceeds the artifact size limit.", error_code="resource_limit")

    @app.exception_handler(ValueError)
    async def _value_error(_req: Request, exc: ValueError) -> JSONResponse:
        return error_json(400, safe_validation_message(exc, "Invalid request"))

    @app.exception_handler(Exception)
    async def _unexpected(_req: Request, _exc: Exception) -> JSONResponse:
        _LOGGER.exception("ASGI request failed")
        return error_json(500, "Request processing failed")


def create_asgi_app(
    host_app: Any = None,
    *,
    config: dict[str, Any] | None = None,
    get_session_id: Any = None,
    routers: tuple[APIRouter, ...] | None = None,
) -> FastAPI:
    """Create the shared FastAPI application backed by ``host_app`` or standalone ``config``."""

    def _bind(fastapi_app: FastAPI) -> None:
        if host_app is not None:
            _bind_shared_state(fastapi_app, host_app, get_session_id)
        else:
            _init_standalone_state(fastapi_app, config or {}, get_session_id)

    @asynccontextmanager
    async def _lifespan(fastapi_app: FastAPI):
        # Ensure state is bound when running under a standard ASGI server.
        if getattr(fastapi_app.state, "host_app", None) is None:
            _bind(fastapi_app)
        yield

    app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None, lifespan=_lifespan)
    # Direct in-worker ASGI calls do not automatically invoke lifespan events.
    _bind(app)
    app.add_middleware(_SecurityAndAdmissionMiddleware, fastapi_app=app)
    _register_exception_handlers(app)

    if routers is None:
        from fwmigrate.web_api.backup_asgi import router as backup_router
        from fwmigrate.web_api.conversion_asgi import router as conversion_router
        from fwmigrate.web_api.diagnostics_asgi import router as diagnostics_router
        from fwmigrate.web_api.portable_cli_asgi import router as portable_cli_router
        from fwmigrate.web_api.reference_asgi import router as reference_router
        from fwmigrate.web_api.sanitizer_asgi import router as sanitizer_router
        from fwmigrate.web_api.simulators_asgi import router as simulators_router
        from fwmigrate.web_api.source_asgi import router as source_router
        from fwmigrate.web_api.tsf_asgi import router as tsf_router

        router_list: list[APIRouter] = [
            reference_router,
            source_router,
            sanitizer_router,
            portable_cli_router,
            diagnostics_router,
            simulators_router,
            conversion_router,
            backup_router,
            tsf_router,
        ]
        if not app.state.config.get("BROWSER_RUNTIME", False):
            from fwmigrate.web_api.chat_asgi import router as chat_router
            from fwmigrate.web_api.frontend_asgi import router as frontend_router
            from fwmigrate.web_api.update_asgi import router as update_router

            router_list.extend([frontend_router, update_router, chat_router])
        routers = tuple(router_list)
    for router in routers:
        app.include_router(router)

    @app.post("/api/session/touch")
    async def session_touch(request: Request):
        from fwmigrate.storage.lifecycle import SESSION_IDLE_TTL_SECONDS

        owner_id = session_id_from(request)
        if not owner_id or not touch_temporary_state(request.app.state.host_app, owner_id):
            return error_json(410, "Cached source expired; please re-send configuration.", error_code="source_expired")
        return {"success": True, "idle_ttl_seconds": int(SESSION_IDLE_TTL_SECONDS)}

    @app.post("/api/session/reset")
    async def session_reset(request: Request):
        cfg = request.app.state.config
        if cfg.get("BROWSER_RUNTIME", False):
            clear_temporary_state(request.app.state.host_app)
        elif cfg.get("WEB_MODE") == "local":
            owner_id = session_id_from(request)
            if owner_id:
                clear_owner_state(request.app.state.host_app, owner_id)
        else:
            return error_json(403, "Session reset is only allowed in local/desktop mode.")
        gc.collect()
        return {"success": True}

    @app.post("/api/session/close")
    async def session_close(request: Request):
        cfg = request.app.state.config
        if cfg.get("BROWSER_RUNTIME", False):
            clear_temporary_state(request.app.state.host_app)
        elif cfg.get("WEB_MODE") == "local":
            owner_id = session_id_from(request)
            if owner_id:
                clear_owner_state(request.app.state.host_app, owner_id)
        else:
            return error_json(403, "Session close is only allowed in local/desktop mode.")
        gc.collect()
        return {"success": True}

    return app
