"""Shared FastAPI ASGI application foundation (mirrors src/fwmigrate/web.py).

Reuses the existing host app's resolved runtime configuration, caches, session
coordinator, request controls, and TSF runtime via ``app.state`` so Static Web
never creates a second cache, session manager, or storage manager.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
import gc
import logging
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
_STREAM_CHUNK = 64 * 1024
_SECURITY_HEADERS: tuple[tuple[bytes, bytes], ...] = (
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
    (b"cache-control", b"no-store, private"),
    (b"pragma", b"no-cache"),
    (b"x-fmt-dispatch", b"asgi"),
)


def error_json(
    status: int,
    message: str,
    *,
    error_code: str | None = None,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    """Return the standard safe JSON error envelope."""
    body: dict[str, Any] = {"success": False, "error": message}
    if error_code:
        body["error_code"] = error_code
    return JSONResponse(status_code=status, content=body, headers=headers)


async def iter_stream_and_close(stream: Any, on_close: Any = None):
    """Yield bounded chunks from a file/artifact stream and always close resources."""
    try:
        while chunk := stream.read(_STREAM_CHUNK):
            yield chunk
    finally:
        try:
            stream.close()
        finally:
            if on_close is not None:
                on_close()


def session_id_from(request: Request) -> str | None:
    """Resolve the trusted session identity from explicit ``app.state``."""
    getter = getattr(request.app.state, "get_session_id", None)
    return getter() if callable(getter) else None


def dependencies_from(request: Request) -> ApplicationDependencies:
    """Build request dependencies from the shared host state on ``app.state``."""
    return build_app_dependencies_from_app(request.app.state.host_app, use_cache=True)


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
    host_app: Any,
    *,
    get_session_id: Any = None,
    routers: tuple[APIRouter, ...] | None = None,
) -> FastAPI:
    """Create the shared FastAPI application backed by ``host_app`` state."""

    @asynccontextmanager
    async def _lifespan(fastapi_app: FastAPI):
        # Ensure shared state is bound when running under a standard ASGI server.
        _bind_shared_state(fastapi_app, host_app, get_session_id)
        yield

    app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None, lifespan=_lifespan)
    # Direct in-worker ASGI calls do not automatically invoke lifespan events.
    _bind_shared_state(app, host_app, get_session_id)
    app.add_middleware(_SecurityAndAdmissionMiddleware, fastapi_app=app)
    _register_exception_handlers(app)

    if routers is None:
        from fwmigrate.web_api.export_tsf_asgi import router as export_tsf_router
        from fwmigrate.web_api.sanitizer_asgi import router as sanitizer_router

        routers = (sanitizer_router, export_tsf_router)
    for router in routers:
        app.include_router(router)

    @app.post("/api/session/reset")
    async def session_reset(request: Request):
        if not request.app.state.config.get("BROWSER_RUNTIME", False):
            return error_json(403, "Session reset is only allowed in local/desktop mode.")
        from fwmigrate.web import clear_app_temporary_state

        clear_app_temporary_state(request.app.state.host_app)
        gc.collect()
        return {"success": True}

    return app
