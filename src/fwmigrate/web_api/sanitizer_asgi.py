"""Minimal FastAPI PoC endpoint for POST /api/source/sanitize (Static Web)."""

from __future__ import annotations

import logging
import os
from typing import Any
from urllib.parse import urlsplit

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict
from starlette.exceptions import HTTPException as StarletteHTTPException

from fwmigrate.application.errors import ApplicationError
from fwmigrate.application.sanitizer import SanitizerService
from fwmigrate.web_api.sanitizer import _parse_keywords
from fwmigrate.web_support.file_source import read_bounded
from fwmigrate.web_support.public_errors import map_application_error, safe_validation_message
from fwmigrate.web_support.reporting import ConfigurationDecodeError, SourceSizeError, _parse_bool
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


class SanitizeRequest(BaseModel):
    """JSON body contract matching the existing Flask /api/source/sanitize route."""

    model_config = ConfigDict(extra="ignore")
    source_vendor: str | None = None
    source: dict[str, Any] | None = None
    source_digest: str | None = None
    source_name: str | None = None
    mode: str = "secrets_only"
    shift_private_ips: bool = False
    mask_comments: bool = True
    custom_keywords: Any = None


def _error_json(status: int, message: str, *, error_code: str | None = None, headers: dict[str, str] | None = None) -> JSONResponse:
    body: dict[str, Any] = {"success": False, "error": message}
    if error_code:
        body["error_code"] = error_code
    return JSONResponse(status_code=status, content=body, headers=headers)


class _SecurityAndAdmissionMiddleware:
    """Thin raw ASGI middleware enforcing shared host/origin, admission, and security headers."""

    def __init__(self, app: Any, flask_app: Any) -> None:
        self.app = app
        self.flask_app = flask_app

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
        denied = check_request_security(
            remote_addr=remote_addr,
            hostname=urlsplit("//" + host_header).hostname,
            path=scope["path"],
            method=scope["method"],
            host_url=f"{scope.get('scheme', 'http')}://{host_header}/",
            origin=req_headers.get("origin"),
            sec_fetch_site=req_headers.get("sec-fetch-site"),
            browser_runtime=bool(self.flask_app.config.get("BROWSER_RUNTIME", False)),
            web_mode=self.flask_app.config.get("WEB_MODE", "public"),
            allowed_hosts=self.flask_app.config.get("ALLOWED_HOSTS", ["localhost", "127.0.0.1", "::1"]),
            allow_dev_origins=bool(self.flask_app.config.get("ALLOW_DEV_ORIGINS", False)),
        )
        if denied is not None:
            await _error_json(denied[0], str(denied[1]["error"]))(scope, receive, _send_with_headers)
            return

        controls = self.flask_app.extensions.get("request_controls")
        shutdown_ok = processing_ok = False
        if controls is not None:
            shutdown_ok, processing_ok, rejection = try_admit_request(
                controls, remote_addr=remote_addr, method=scope["method"], path=scope["path"],
            )
            if rejection is not None:
                status, body, extra = rejection
                await _error_json(status, str(body["error"]), error_code=str(body.get("error_code")), headers=extra)(
                    scope, receive, _send_with_headers,
                )
                return
        try:
            await self.app(scope, receive, _send_with_headers)
        finally:
            if controls is not None:
                release_request_permits(controls, shutdown_ok, processing_ok)


def create_sanitizer_app(flask_app: Any, *, get_session_id: Any = None) -> FastAPI:
    """Create a minimal FastAPI app serving only POST /api/source/sanitize."""
    app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)
    app.add_middleware(_SecurityAndAdmissionMiddleware, flask_app=flask_app)

    @app.exception_handler(RequestValidationError)
    async def _validation_error(_req: Request, _exc: RequestValidationError) -> JSONResponse:
        return _error_json(400, "Invalid sanitization request")

    @app.exception_handler(StarletteHTTPException)
    async def _http_error(_req: Request, exc: StarletteHTTPException) -> JSONResponse:
        msg = "Method not allowed" if exc.status_code == 405 else "Not found" if exc.status_code == 404 else "Invalid request"
        return _error_json(exc.status_code, msg)

    @app.exception_handler(ApplicationError)
    async def _app_error(_req: Request, exc: ApplicationError) -> JSONResponse:
        status, code, msg = map_application_error(exc)
        return _error_json(status, msg, error_code=code)

    @app.exception_handler(ConfigurationDecodeError)
    async def _decode_error(_req: Request, _exc: ConfigurationDecodeError) -> JSONResponse:
        return _error_json(400, "Configuration file is not valid UTF-8.")

    @app.exception_handler(SourceSizeError)
    async def _size_error(_req: Request, exc: SourceSizeError) -> JSONResponse:
        return _error_json(413, safe_validation_message(exc, "Source exceeds the configured size limit."), error_code="resource_limit")

    @app.exception_handler(ValueError)
    async def _value_error(_req: Request, exc: ValueError) -> JSONResponse:
        return _error_json(400, safe_validation_message(exc, "Invalid sanitization request"))

    @app.exception_handler(Exception)
    async def _unexpected(_req: Request, _exc: Exception) -> JSONResponse:
        _LOGGER.exception("Configuration sanitization failed")
        return _error_json(500, "Configuration sanitization failed")

    @app.post("/api/source/sanitize")
    async def source_sanitize(request: Request, data: SanitizeRequest | None = None) -> dict[str, Any]:
        deps = build_app_dependencies_from_app(flask_app, use_cache=True)
        svc = SanitizerService(deps)
        mounted = request.scope.get("fwmigrate.browser_mount")
        if mounted:
            limit = int(deps.max_source_bytes)
            if os.stat(mounted).st_size > limit:
                raise SourceSizeError("Source configuration exceeds the size limit.")
            form = request.scope.get("fwmigrate.browser_form") or {}
            mask_raw = form.get("mask_comments")
            with open(mounted, "rb") as stream:
                raw_bytes = read_bounded(stream, max_bytes=limit)
            return svc.sanitize(
                raw_bytes=raw_bytes,
                filename=str(form.get("filename") or "configuration"),
                source_vendor=str(form.get("source_vendor") or form.get("vendor") or ""),
                mode=str(form.get("mode") or "secrets_only").strip(),
                shift_private_ips=_parse_bool(form.get("shift_private_ips")),
                mask_comments=True if mask_raw is None else _parse_bool(mask_raw),
                custom_keywords=_parse_keywords(form.get("custom_keywords")),
            )
        if data is None:
            raise ValueError("Upload a configuration file or send a JSON sanitization request.")
        session_id = get_session_id() if callable(get_session_id) else None
        return svc.sanitize(
            source_vendor=data.source_vendor,
            source=data.source,
            source_digest=data.source_digest,
            source_name=data.source_name,
            session_id=session_id,
            mode=str(data.mode or "secrets_only").strip(),
            shift_private_ips=bool(data.shift_private_ips),
            mask_comments=bool(data.mask_comments),
            custom_keywords=_parse_keywords(data.custom_keywords),
        )

    return app
