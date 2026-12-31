"""Shared FastAPI/ASGI transport primitives for all migrated API routes.

Centralizes trusted WORKERFS mounts, standard FastAPI file uploads, binary
streaming responses, Desktop native artifact transfer tokens, and shared export
concurrency permits so route handlers only call application services.
"""

from __future__ import annotations

import asyncio
import io
import os
from pathlib import Path
from typing import Any, Callable
from urllib.parse import quote

from fastapi import Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
import orjson

from fwmigrate.application.contracts import ArtifactResult
from fwmigrate.infrastructure.artifact_storage import artifact_file_for_app
from fwmigrate.web_support.file_source import read_bounded
from fwmigrate.web_support.reporting import SourceSizeError

_STREAM_CHUNK = 64 * 1024


def _content_disposition_attachment(filename: str | None) -> str:
    base = os.path.basename(filename or "download").replace("\r", "").replace("\n", "")
    ascii_name = base.encode("ascii", "replace").decode("ascii").replace('"', "_") or "download"
    if base == ascii_name:
        return f'attachment; filename="{ascii_name}"'
    return f"attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{quote(base, safe='')}"


async def run_blocking(request: Request, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """Run blocking CPU/IO work on a worker thread for native runtimes, inline in Static Web."""
    if request.app.state.config.get("EXECUTION_MODE") == "threaded":
        return await asyncio.to_thread(fn, *args, **kwargs)
    return fn(*args, **kwargs)


def json_fast_response(
    payload: Any,
    *,
    status_code: int = 200,
    headers: dict[str, str] | None = None,
) -> Response:
    """Serialize payload with orjson directly, skipping FastAPI's recursive jsonable_encoder."""
    return Response(
        content=orjson.dumps(payload, option=orjson.OPT_NON_STR_KEYS),
        status_code=status_code,
        media_type="application/json",
        headers=headers,
    )


def error_json(
    status: int,
    message: str,
    *,
    error_code: str | None = None,
    headers: dict[str, str] | None = None,
) -> Response:
    """Return the standard safe JSON error envelope."""
    body: dict[str, Any] = {"success": False, "error": message}
    if error_code:
        body["error_code"] = error_code
    return json_fast_response(body, status_code=status, headers=headers)


async def _iter_stream_chunks(stream: Any):
    """Read and yield bounded chunks from a stream; ownership stays with _OwnedStreamingResponse."""
    while chunk := stream.read(_STREAM_CHUNK):
        yield chunk


class _OwnedStreamingResponse(StreamingResponse):
    """Single idempotent resource owner guaranteeing close/release on completion, 413, disconnect, or error."""

    def __init__(self, stream: Any, *, on_close: Callable[[], Any] | None = None, **kwargs: Any) -> None:
        self._owned_stream = stream
        self._owned_on_close = on_close
        self._cleaned = False
        super().__init__(_iter_stream_chunks(stream), **kwargs)

    def _cleanup(self) -> None:
        if self._cleaned:
            return
        self._cleaned = True
        try:
            close = getattr(self._owned_stream, "close", None)
            if callable(close):
                close()
        finally:
            if self._owned_on_close is not None:
                self._owned_on_close()

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        try:
            await super().__call__(scope, receive, send)
        finally:
            self._cleanup()


def mounted_file_from(request: Request) -> tuple[Path, dict[str, Any]] | None:
    """Return ``(path, form_metadata)`` from trusted worker ASGI scope, never JSON."""
    mounted = request.scope.get("fwmigrate.browser_mount")
    if not mounted or not isinstance(mounted, str):
        return None
    raw_form = request.scope.get("fwmigrate.browser_form")
    return Path(mounted), (raw_form if isinstance(raw_form, dict) else {})


def read_mounted_file(path: Path, *, max_bytes: int) -> bytes:
    """Read at most ``max_bytes`` from a trusted WORKERFS-mounted file."""
    if os.stat(path).st_size > max_bytes:
        raise SourceSizeError("Source configuration exceeds the size limit.")
    with open(path, "rb") as stream:
        return read_bounded(stream, max_bytes=max_bytes)


def is_multipart_request(request: Request) -> bool:
    return "multipart/form-data" in (request.headers.get("content-type") or "").lower()


async def read_upload_bytes(upload: Any, *, max_bytes: int) -> bytes:
    """Read at most ``max_bytes`` from a FastAPI/Starlette UploadFile."""
    buf = bytearray()
    while chunk := await upload.read(_STREAM_CHUNK):
        if len(buf) + len(chunk) > max_bytes:
            raise SourceSizeError("Source configuration exceeds the size limit.")
        buf.extend(chunk)
    return bytes(buf)


async def read_source_upload_or_mount(
    request: Request,
    *,
    max_bytes: int,
    file_fields: tuple[str, ...] = ("file",),
) -> tuple[bytes, str, dict[str, Any]] | None:
    """Normalize trusted WORKERFS mounts and native HTTP multipart uploads."""
    mount = mounted_file_from(request)
    if mount is not None:
        path, form = mount
        return read_mounted_file(path, max_bytes=max_bytes), str(form.get("filename") or path.name or "configuration"), form
    if not is_multipart_request(request):
        return None
    form = await request.form()
    upload = None
    for field in file_fields:
        candidate = form.get(field)
        if candidate is not None and hasattr(candidate, "read"):
            upload = candidate
            break
    if upload is None:
        return None
    filename = str(getattr(upload, "filename", None) or form.get("filename") or "configuration")
    try:
        raw_bytes = await read_upload_bytes(upload, max_bytes=max_bytes)
    finally:
        await upload.close()
    form_dict: dict[str, Any] = {k: v for k, v in form.items() if not hasattr(v, "read")}
    return raw_bytes, filename, form_dict


def acquire_export_permit(request: Request) -> tuple[Callable[[], None], JSONResponse | None]:
    """Acquire the shared export concurrency semaphore from ``app.state.controls``."""
    controls = getattr(request.app.state, "controls", None)
    export_sem = controls.get("exports") if controls else None
    if export_sem is not None and not export_sem.acquire(blocking=False):
        return (lambda: None), error_json(
            429,
            "Workbook export is busy; retry later",
            error_code="export_busy",
            headers={"Retry-After": "1"},
        )
    released = False

    def _release() -> None:
        nonlocal released
        if not released and export_sem is not None:
            released = True
            export_sem.release()

    return _release, None


def stream_artifact_response(
    request: Request,
    artifact: ArtifactResult,
    *,
    on_close: Callable[[], Any] | None = None,
) -> JSONResponse | StreamingResponse:
    """Return a Desktop native transfer token or stream the binary artifact directly."""
    register = request.scope.get("fwmigrate.register_artifact")
    content = artifact.content
    if callable(register):
        stream = artifact_file_for_app(request.app.state) if isinstance(content, bytes) else content
        try:
            if isinstance(content, bytes):
                stream.write(content)
            token, size = register(stream)
        except BaseException:
            stream.close()
            raise
        if on_close is not None:
            on_close()
        return JSONResponse(
            content={"token": token, "size": size, "filename": artifact.filename, "mimetype": artifact.mimetype},
            headers={"Cache-Control": "no-store", "X-Desktop-Transfer": "1"},
        )

    stream = io.BytesIO(content) if isinstance(content, bytes) else content
    return _OwnedStreamingResponse(
        stream,
        on_close=on_close,
        media_type=artifact.mimetype,
        headers={"Content-Disposition": _content_disposition_attachment(artifact.filename)},
    )


def stream_file_response(
    path: str | Path,
    *,
    filename: str,
    media_type: str = "application/octet-stream",
    on_close: Callable[[], Any] | None = None,
) -> StreamingResponse:
    """Stream an existing file with guaranteed close and optional release callback."""
    handle = open(path, "rb")
    return _OwnedStreamingResponse(
        handle,
        on_close=on_close,
        media_type=media_type,
        headers={"Content-Disposition": _content_disposition_attachment(filename)},
    )
