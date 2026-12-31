"""FastAPI ASGI PoC endpoint for POST /api/source/sanitize (Static Web)."""

from __future__ import annotations

import logging
from typing import Any
from urllib.parse import urlsplit

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, ValidationError as PydanticValidationError
from python_multipart.multipart import MultipartParser, parse_options_header
from starlette.exceptions import HTTPException as StarletteHTTPException

from fwmigrate.application.errors import (
    ApplicationError,
    SourceCacheExpired,
    SourceDecodeError,
    SourceLimitError,
)
from fwmigrate.application.sanitizer import SanitizerService
from fwmigrate.web_api.sanitizer import _parse_keywords
from fwmigrate.web_support.public_errors import map_application_error, safe_validation_message
from fwmigrate.web_support.reporting import ConfigurationDecodeError, SourceSizeError, _parse_bool
from fwmigrate.web_support.request_controls import (
    check_request_security,
    release_request_permits,
    try_admit_request,
)
from fwmigrate.web_support.request_source import build_app_dependencies_from_app

try:
    import orjson as _orjson
except ImportError:  # pragma: no cover - stdlib fallback
    _orjson = None

_LOGGER = logging.getLogger(__name__)
_DISPATCH_HEADER = ("X-FMT-Dispatch", "asgi")
_SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; connect-src 'self'; img-src 'self' data: blob:; "
        "style-src 'self' 'unsafe-inline'; script-src 'self'; font-src 'self' data:; "
        "object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cache-Control": "no-store, private",
    "Pragma": "no-cache",
    _DISPATCH_HEADER[0]: _DISPATCH_HEADER[1],
}
_MAX_MULTIPART_FIELDS = 64
_MAX_MULTIPART_FILES = 8
_MAX_FIELD_BYTES = 1024 * 1024


class SanitizeJsonRequest(BaseModel):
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


def _json_response(payload: dict[str, Any], status_code: int = 200, extra_headers: dict[str, str] | None = None) -> JSONResponse:
    headers = dict(_SECURITY_HEADERS)
    if extra_headers:
        headers.update(extra_headers)
    if _orjson is not None:
        from starlette.responses import Response

        try:
            body = _orjson.dumps(payload, option=_orjson.OPT_NON_STR_KEYS | _orjson.OPT_PASSTHROUGH_DATETIME) + b"\n"
            return Response(content=body, status_code=status_code, media_type="application/json", headers=headers)
        except (TypeError, ValueError):
            pass
    return JSONResponse(content=payload, status_code=status_code, headers=headers)


async def _read_body_bounded(request: Request, max_bytes: int) -> bytes:
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            declared = int(content_length)
        except ValueError as exc:
            raise ValueError("Invalid Content-Length header.") from exc
        if declared < 0:
            raise ValueError("Invalid Content-Length header.")
        if declared > max_bytes:
            raise SourceLimitError("Source configuration exceeds the size limit.")
    buf = bytearray()
    async for chunk in request.stream():
        if not chunk:
            continue
        if len(buf) + len(chunk) > max_bytes:
            raise SourceLimitError("Source configuration exceeds the size limit.")
        buf.extend(chunk)
    return bytes(buf)


def _parse_multipart_inline(
    content_type_header: str,
    body: bytes,
    *,
    max_file_bytes: int,
) -> tuple[dict[str, str], tuple[str, bytes] | None]:
    """Threadless, bounded in-memory multipart parser for Pyodide WASM.

    Avoids Starlette's UploadFile/SpooledTemporaryFile threadpool dispatch when
    uploads exceed the 1 MiB spool threshold.
    """
    _, options = parse_options_header(content_type_header.encode("latin-1"))
    boundary = options.get(b"boundary")
    if not boundary:
        raise ValueError("Missing multipart boundary.")

    fields: dict[str, str] = {}
    file_result: tuple[str, bytes] | None = None

    part_headers: dict[bytes, bytes] = {}
    hdr_name = bytearray()
    hdr_val = bytearray()
    part_data = bytearray()
    part_name = ""
    part_filename: str | None = None
    is_file = False
    file_count = 0
    field_count = 0

    def _finish_header() -> None:
        if hdr_name:
            part_headers[bytes(hdr_name).lower()] = bytes(hdr_val)
            hdr_name.clear()
            hdr_val.clear()

    def _on_part_begin() -> None:
        nonlocal part_name, part_filename, is_file
        part_headers.clear()
        hdr_name.clear()
        hdr_val.clear()
        part_data.clear()
        part_name = ""
        part_filename = None
        is_file = False

    def _on_header_field(data: bytes, start: int, end: int) -> None:
        hdr_name.extend(data[start:end])

    def _on_header_value(data: bytes, start: int, end: int) -> None:
        hdr_val.extend(data[start:end])

    def _on_header_end() -> None:
        _finish_header()

    def _on_headers_finished() -> None:
        nonlocal part_name, part_filename, is_file, file_count, field_count
        disp = part_headers.get(b"content-disposition", b"")
        _, params = parse_options_header(disp)
        name_raw = params.get(b"name", b"")
        part_name = name_raw.decode("utf-8", errors="replace")
        if b"filename" in params:
            file_count += 1
            if file_count > _MAX_MULTIPART_FILES:
                raise ValueError("Too many uploaded files.")
            part_filename = params[b"filename"].decode("utf-8", errors="replace")
            is_file = True
        else:
            field_count += 1
            if field_count > _MAX_MULTIPART_FIELDS:
                raise ValueError("Too many form fields.")
            is_file = False

    def _on_part_data(data: bytes, start: int, end: int) -> None:
        chunk_len = end - start
        limit = max_file_bytes if is_file else _MAX_FIELD_BYTES
        if len(part_data) + chunk_len > limit:
            if is_file:
                raise SourceLimitError("Source configuration exceeds the size limit.")
            raise ValueError("Form field exceeds size limit.")
        part_data.extend(data[start:end])

    def _on_part_end() -> None:
        nonlocal file_result
        if is_file:
            if part_name == "file" and part_filename and file_result is None:
                file_result = (part_filename, bytes(part_data))
        else:
            fields.setdefault(part_name, part_data.decode("utf-8", errors="replace"))
        part_data.clear()

    parser = MultipartParser(
        boundary,
        callbacks={
            "on_part_begin": _on_part_begin,
            "on_header_field": _on_header_field,
            "on_header_value": _on_header_value,
            "on_header_end": _on_header_end,
            "on_headers_finished": _on_headers_finished,
            "on_part_data": _on_part_data,
            "on_part_end": _on_part_end,
        },
    )
    try:
        parser.write(body)
        parser.finalize()
    finally:
        part_data.clear()
    return fields, file_result


def create_sanitizer_app(flask_app: Any, *, get_session_id: Any = None) -> FastAPI:
    """Create a minimal FastAPI app serving only POST /api/source/sanitize.

    Shares the host Flask app's config, caches, session coordinator, and
    request controls so Static Web never creates a parallel state store.
    """
    app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)

    @app.exception_handler(RequestValidationError)
    async def _validation_error(_request: Request, _exc: RequestValidationError) -> JSONResponse:
        return _json_response({"success": False, "error": "Invalid sanitization request"}, status_code=400)

    @app.exception_handler(StarletteHTTPException)
    async def _http_error(_request: Request, exc: StarletteHTTPException) -> JSONResponse:
        message = "Method not allowed" if exc.status_code == 405 else "Not found" if exc.status_code == 404 else "Invalid request"
        return _json_response({"success": False, "error": message}, status_code=exc.status_code)

    @app.exception_handler(Exception)
    async def _unexpected_error(_request: Request, exc: Exception) -> JSONResponse:
        if isinstance(exc, ApplicationError):
            status, error_code, message = map_application_error(exc)
            return _json_response({"success": False, "error": message, "error_code": error_code}, status_code=status)
        _LOGGER.exception("ASGI sanitization failed")
        return _json_response({"success": False, "error": "Configuration sanitization failed"}, status_code=500)

    @app.post("/api/source/sanitize")
    async def source_sanitize(request: Request) -> JSONResponse:
        host_header = request.headers.get("host") or request.url.netloc
        hostname = urlsplit("//" + host_header).hostname
        host_url = f"{request.url.scheme}://{host_header}/"
        remote_addr = request.client.host if request.client else None

        denied = check_request_security(
            remote_addr=remote_addr,
            hostname=hostname,
            path=request.url.path,
            method=request.method,
            host_url=host_url,
            origin=request.headers.get("origin"),
            sec_fetch_site=request.headers.get("sec-fetch-site"),
            browser_runtime=bool(flask_app.config.get("BROWSER_RUNTIME", False)),
            web_mode=flask_app.config.get("WEB_MODE", "public"),
            allowed_hosts=flask_app.config.get("ALLOWED_HOSTS", ["localhost", "127.0.0.1", "::1"]),
            allow_dev_origins=bool(flask_app.config.get("ALLOW_DEV_ORIGINS", False)),
        )
        if denied is not None:
            status, body = denied
            return _json_response(body, status_code=status)

        controls = flask_app.extensions.get("request_controls")
        shutdown_acquired = False
        processing_acquired = False
        if controls is not None:
            shutdown_acquired, processing_acquired, rejection = try_admit_request(
                controls,
                remote_addr=remote_addr,
                method=request.method,
                path=request.url.path,
            )
            if rejection is not None:
                status, body, extra_headers = rejection
                return _json_response(body, status_code=status, extra_headers=extra_headers)

        body_bytes: bytes | None = None
        try:
            deps = build_app_dependencies_from_app(flask_app, use_cache=True)
            svc = SanitizerService(deps)
            max_content = int(flask_app.config.get("MAX_CONTENT_LENGTH") or (deps.max_source_bytes + 1_000_000))
            max_source = int(deps.max_source_bytes)
            content_type = request.headers.get("content-type", "")
            content_type_lower = content_type.lower()
            session_id = get_session_id() if callable(get_session_id) else None

            body_bytes = await _read_body_bounded(request, max_content)

            if content_type_lower.startswith("multipart/form-data"):
                fields, uploaded = _parse_multipart_inline(content_type, body_bytes, max_file_bytes=max_source)
                body_bytes = None
                if uploaded is None:
                    raise ValueError("Upload a configuration file or send a JSON sanitization request.")
                filename, raw_bytes = uploaded
                mask_comments_raw = fields.get("mask_comments")
                result = svc.sanitize(
                    raw_bytes=raw_bytes,
                    filename=filename,
                    source_vendor=fields.get("source_vendor") or fields.get("vendor") or "",
                    mode=(fields.get("mode") or "secrets_only").strip(),
                    shift_private_ips=_parse_bool(fields.get("shift_private_ips")),
                    mask_comments=True if mask_comments_raw is None else _parse_bool(mask_comments_raw),
                    custom_keywords=_parse_keywords(fields.get("custom_keywords")),
                )
            else:
                if not body_bytes:
                    raise ValueError("Upload a configuration file or send a JSON sanitization request.")
                try:
                    raw_payload = (
                        _orjson.loads(body_bytes)
                        if _orjson is not None
                        else __import__("json").loads(body_bytes)
                    )
                except Exception as exc:
                    raise ValueError("Upload a configuration file or send a JSON sanitization request.") from exc
                body_bytes = None
                if not isinstance(raw_payload, dict):
                    raise ValueError("Upload a configuration file or send a JSON sanitization request.")
                try:
                    parsed = SanitizeJsonRequest.model_validate(raw_payload)
                except PydanticValidationError as exc:
                    raise ValueError("Invalid sanitization request") from exc
                result = svc.sanitize(
                    source_vendor=parsed.source_vendor,
                    source=parsed.source,
                    source_digest=parsed.source_digest,
                    source_name=parsed.source_name,
                    session_id=session_id,
                    mode=str(parsed.mode or "secrets_only").strip(),
                    shift_private_ips=bool(parsed.shift_private_ips),
                    mask_comments=bool(parsed.mask_comments),
                    custom_keywords=_parse_keywords(parsed.custom_keywords),
                )
            return _json_response(result, status_code=200)
        except (ConfigurationDecodeError, SourceDecodeError):
            return _json_response({"success": False, "error": "Configuration file is not valid UTF-8."}, status_code=400)
        except (SourceLimitError, SourceSizeError) as exc:
            status, error_code, message = map_application_error(
                exc if isinstance(exc, SourceLimitError) else SourceLimitError(str(exc))
            )
            return _json_response({"success": False, "error": message, "error_code": error_code}, status_code=status)
        except SourceCacheExpired as exc:
            status, error_code, message = map_application_error(exc)
            return _json_response({"success": False, "error": message, "error_code": error_code}, status_code=status)
        except ValueError as exc:
            return _json_response(
                {"success": False, "error": safe_validation_message(exc, "Invalid sanitization request")},
                status_code=400,
            )
        except Exception:
            _LOGGER.exception("Configuration sanitization failed")
            return _json_response({"success": False, "error": "Configuration sanitization failed"}, status_code=500)
        finally:
            body_bytes = None
            if controls is not None:
                release_request_permits(controls, shutdown_acquired, processing_acquired)

    return app
