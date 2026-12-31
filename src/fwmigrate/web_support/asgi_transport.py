"""Shared FastAPI/ASGI transport primitives for all migrated API routes.

Centralizes trusted WORKERFS mounts, standard FastAPI file uploads, binary
streaming responses, Desktop native artifact transfer tokens, and shared export
concurrency permits so route handlers only call application services.
"""

from __future__ import annotations

import io
import os
from pathlib import Path
from typing import Any, Callable

from fastapi import Request
from fastapi.responses import JSONResponse, StreamingResponse

from fwmigrate.application.contracts import ArtifactResult
from fwmigrate.infrastructure.artifact_storage import artifact_file_for_app
from fwmigrate.web_support.file_source import read_bounded
from fwmigrate.web_support.reporting import SourceSizeError

_STREAM_CHUNK = 64 * 1024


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


async def iter_stream_and_close(stream: Any, on_close: Callable[[], Any] | None = None):
    """Yield bounded chunks from a stream and always close resources."""
    try:
        while chunk := stream.read(_STREAM_CHUNK):
            yield chunk
    finally:
        try:
            stream.close()
        finally:
            if on_close is not None:
                on_close()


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
        host_app = request.app.state.host_app
        stream = artifact_file_for_app(host_app) if isinstance(content, bytes) else content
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
    safe_name = os.path.basename(artifact.filename or "download")
    return StreamingResponse(
        iter_stream_and_close(stream, on_close=on_close),
        media_type=artifact.mimetype,
        headers={"Content-Disposition": f'attachment; filename="{safe_name}"'},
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
    safe_name = os.path.basename(filename or "download")
    return StreamingResponse(
        iter_stream_and_close(handle, on_close=on_close),
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{safe_name}"'},
    )
