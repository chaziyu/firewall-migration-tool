"""Minimal FastAPI PoC endpoints for Static Web runtime risk validation."""

from __future__ import annotations

from contextlib import ExitStack
import gc
import io
import logging
import os
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict
from starlette.exceptions import HTTPException as StarletteHTTPException

from fwmigrate.application.contracts import SourceInput
from fwmigrate.application.errors import ApplicationError, SourceDecodeError, SourceLimitError
from fwmigrate.application.sanitizer import SanitizerService
from fwmigrate.application.source.intake import SourceIntakeService
from fwmigrate.infrastructure.artifact_storage import (
    ArtifactSizeLimitError,
    ArtifactStorageBusyError,
    artifact_file_for_app,
)
from fwmigrate.source_reporting import ExcelExportProfile, ExcelExportUnavailableError
from fwmigrate.source_reporting.options import ExcelReportLimitError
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


class ExcelExportRequest(BaseModel):
    """JSON body contract matching POST /api/extract/excel."""

    model_config = ConfigDict(extra="ignore")
    source_vendor: str = "fortigate"
    source: dict[str, Any] | None = None
    source_digest: str | None = None
    source_name: str | None = None
    evidence_id: str | None = None
    excel_profile: str = "fast"


def _error_json(status: int, message: str, *, error_code: str | None = None, headers: dict[str, str] | None = None) -> JSONResponse:
    body: dict[str, Any] = {"success": False, "error": message}
    if error_code:
        body["error_code"] = error_code
    return JSONResponse(status_code=status, content=body, headers=headers)


async def _iter_stream_and_close(stream: Any, on_close: Any = None):
    try:
        while chunk := stream.read(_STREAM_CHUNK):
            yield chunk
    finally:
        try:
            stream.close()
        finally:
            if on_close is not None:
                on_close()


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
    """Create the Phase 1+2 FastAPI PoC app sharing Flask runtime state."""
    app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)
    app.add_middleware(_SecurityAndAdmissionMiddleware, flask_app=flask_app)

    def _session_id() -> str | None:
        return get_session_id() if callable(get_session_id) else None

    @app.exception_handler(RequestValidationError)
    async def _validation_error(_req: Request, _exc: RequestValidationError) -> JSONResponse:
        return _error_json(400, "Invalid request")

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

    @app.exception_handler(ArtifactStorageBusyError)
    async def _storage_busy(_req: Request, _exc: ArtifactStorageBusyError) -> JSONResponse:
        return _error_json(429, "Export storage is busy. Please retry.", error_code="export_storage_busy")

    @app.exception_handler(ArtifactSizeLimitError)
    async def _artifact_limit(_req: Request, _exc: ArtifactSizeLimitError) -> JSONResponse:
        return _error_json(413, "Export exceeds the artifact size limit.", error_code="resource_limit")

    @app.exception_handler(ValueError)
    async def _value_error(_req: Request, exc: ValueError) -> JSONResponse:
        return _error_json(400, safe_validation_message(exc, "Invalid request"))

    @app.exception_handler(Exception)
    async def _unexpected(_req: Request, _exc: Exception) -> JSONResponse:
        _LOGGER.exception("ASGI request failed")
        return _error_json(500, "Request processing failed")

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
        return svc.sanitize(
            source_vendor=data.source_vendor,
            source=data.source,
            source_digest=data.source_digest,
            source_name=data.source_name,
            session_id=_session_id(),
            mode=str(data.mode or "secrets_only").strip(),
            shift_private_ips=bool(data.shift_private_ips),
            mask_comments=bool(data.mask_comments),
            custom_keywords=_parse_keywords(data.custom_keywords),
        )

    @app.post("/api/extract/excel")
    async def extract_excel(request: Request, data: ExcelExportRequest):
        controls = flask_app.extensions.get("request_controls")
        export_sem = controls.get("exports") if controls else None
        if export_sem is not None and not export_sem.acquire(blocking=False):
            return _error_json(429, "Workbook export is busy; retry later", error_code="export_busy", headers={"Retry-After": "1"})
        released = False

        def _release_export() -> None:
            nonlocal released
            if not released and export_sem is not None:
                released = True
                export_sem.release()

        output = None
        try:
            try:
                profile = ExcelExportProfile(data.excel_profile)
            except (TypeError, ValueError):
                _release_export()
                return _error_json(400, "excel_profile must be one of: fast, full")
            deps = build_app_dependencies_from_app(flask_app, use_cache=True)
            source_input = SourceInput(
                vendor=deps.source_reporters.get(data.source_vendor).vendor_id,
                evidence=data.source,
                source_digest=data.source_digest,
                source_name=data.source_name,
                session_id=_session_id(),
                use_cache=True,
                max_bytes=int(deps.max_source_bytes),
                evidence_id=data.evidence_id,
            )
            try:
                entry = SourceIntakeService(deps).analyze(source_input)
            except SourceLimitError as exc:
                raise SourceSizeError(str(exc)) from exc
            except SourceDecodeError as exc:
                raise ConfigurationDecodeError(str(exc)) from exc
            output = artifact_file_for_app(flask_app)
            from fwmigrate.application.source.export import SourceExportService

            artifact = SourceExportService(deps).export_excel(entry, profile=profile, output=output)
            register = request.scope.get("fwmigrate.register_artifact")
            if callable(register):
                stream = artifact_file_for_app(flask_app) if isinstance(artifact.content, bytes) else artifact.content
                try:
                    if isinstance(artifact.content, bytes):
                        stream.write(artifact.content)
                    token, size = register(stream)
                except BaseException:
                    stream.close()
                    raise
                _release_export()
                return JSONResponse(
                    content={"token": token, "size": size, "filename": artifact.filename, "mimetype": artifact.mimetype},
                    headers={"Cache-Control": "no-store", "X-Desktop-Transfer": "1"},
                )
            stream = io.BytesIO(artifact.content) if isinstance(artifact.content, bytes) else artifact.content
            output = None  # Ownership transferred to StreamingResponse generator.
            return StreamingResponse(
                _iter_stream_and_close(stream, on_close=_release_export),
                media_type=artifact.mimetype,
                headers={"Content-Disposition": f'attachment; filename="{os.path.basename(artifact.filename)}"'},
            )
        except ExcelReportLimitError:
            if output is not None:
                output.close()
            _release_export()
            return _error_json(422, "Report exceeds Excel worksheet limits. Reduce the source scope and retry.")
        except ExcelExportUnavailableError:
            if output is not None:
                output.close()
            _release_export()
            return _error_json(503, "Excel export is unavailable for this source.")
        except KeyError:
            if output is not None:
                output.close()
            _release_export()
            return _error_json(422, "Vendor-native Excel is not available")
        except BaseException:
            if output is not None:
                output.close()
            _release_export()
            raise

    @app.post("/api/tsf/upload")
    async def tsf_upload(request: Request):
        bridge = flask_app.extensions.get("tsf_asgi_bridge")
        mounted = request.scope.get("fwmigrate.browser_mount")
        if bridge is None or not mounted:
            return _error_json(400, "A TSF (.zip, .tgz, .tar.gz) file is required.")
        from fwmigrate.application.tsf.ingestion import TsfBusyError

        form = request.scope.get("fwmigrate.browser_form") or {}
        try:
            payload = bridge["start_upload"](
                str(form.get("filename") or ""),
                owner=_session_id(),
                mounted_path=Path(mounted),
                progress=request.scope.get("fwmigrate.browser_progress"),
            )
            return JSONResponse(content=payload, status_code=202)
        except TsfBusyError as exc:
            return _error_json(429, str(exc), error_code="tsf_busy", headers={"Retry-After": "5"})
        except (RuntimeError, OSError):
            return _error_json(500, "Failed to open TSF archive.")

    @app.get("/api/tsf/download")
    async def tsf_download(session_id: str = "", path: str = ""):
        bridge = flask_app.extensions.get("tsf_asgi_bridge")
        if bridge is None:
            return _error_json(503, "TSF service is unavailable.")
        resolved, download_name, readers = bridge["resolve_download"](session_id, path, caller=_session_id())
        handle = None
        try:
            handle = open(resolved, "rb")
        except BaseException:
            readers.close()
            raise
        safe_name = os.path.basename(download_name or "download")
        return StreamingResponse(
            _iter_stream_and_close(handle, on_close=(readers.close if isinstance(readers, ExitStack) else None)),
            media_type="application/octet-stream",
            headers={"Content-Disposition": f'attachment; filename="{safe_name}"'},
        )

    @app.post("/api/session/reset")
    async def session_reset():
        if not flask_app.config.get("BROWSER_RUNTIME", False):
            return _error_json(403, "Session reset is only allowed in local/desktop mode.")
        from fwmigrate.web import clear_app_temporary_state

        clear_app_temporary_state(flask_app)
        gc.collect()
        return {"success": True}

    return app
