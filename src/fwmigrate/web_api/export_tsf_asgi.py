"""FastAPI router for Excel streaming export and TSF upload/download PoC routes."""

from __future__ import annotations

from contextlib import ExitStack
import io
import os
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict

from fwmigrate.application.contracts import SourceInput
from fwmigrate.application.errors import SourceDecodeError, SourceLimitError
from fwmigrate.application.source.intake import SourceIntakeService
from fwmigrate.infrastructure.artifact_storage import artifact_file_for_app
from fwmigrate.source_reporting import ExcelExportProfile, ExcelExportUnavailableError
from fwmigrate.source_reporting.options import ExcelReportLimitError
from fwmigrate.web_asgi import (
    dependencies_from,
    error_json,
    iter_stream_and_close,
    session_id_from,
)
from fwmigrate.web_support.reporting import ConfigurationDecodeError, SourceSizeError

router = APIRouter()


class ExcelExportRequest(BaseModel):
    """JSON body contract matching POST /api/extract/excel."""

    model_config = ConfigDict(extra="ignore")
    source_vendor: str = "fortigate"
    source: dict[str, Any] | None = None
    source_digest: str | None = None
    source_name: str | None = None
    evidence_id: str | None = None
    excel_profile: str = "fast"


@router.post("/api/extract/excel")
async def extract_excel(request: Request, data: ExcelExportRequest):
    controls = request.app.state.controls
    export_sem = controls.get("exports") if controls else None
    if export_sem is not None and not export_sem.acquire(blocking=False):
        return error_json(429, "Workbook export is busy; retry later", error_code="export_busy", headers={"Retry-After": "1"})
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
            return error_json(400, "excel_profile must be one of: fast, full")
        deps = dependencies_from(request)
        source_input = SourceInput(
            vendor=deps.source_reporters.get(data.source_vendor).vendor_id,
            evidence=data.source,
            source_digest=data.source_digest,
            source_name=data.source_name,
            session_id=session_id_from(request),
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
        host_app = request.app.state.host_app
        output = artifact_file_for_app(host_app)
        from fwmigrate.application.source.export import SourceExportService

        artifact = SourceExportService(deps).export_excel(entry, profile=profile, output=output)
        register = request.scope.get("fwmigrate.register_artifact")
        if callable(register):
            stream = artifact_file_for_app(host_app) if isinstance(artifact.content, bytes) else artifact.content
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
            iter_stream_and_close(stream, on_close=_release_export),
            media_type=artifact.mimetype,
            headers={"Content-Disposition": f'attachment; filename="{os.path.basename(artifact.filename)}"'},
        )
    except ExcelReportLimitError:
        if output is not None:
            output.close()
        _release_export()
        return error_json(422, "Report exceeds Excel worksheet limits. Reduce the source scope and retry.")
    except ExcelExportUnavailableError:
        if output is not None:
            output.close()
        _release_export()
        return error_json(503, "Excel export is unavailable for this source.")
    except KeyError:
        if output is not None:
            output.close()
        _release_export()
        return error_json(422, "Vendor-native Excel is not available")
    except BaseException:
        if output is not None:
            output.close()
        _release_export()
        raise


@router.post("/api/tsf/upload")
async def tsf_upload(request: Request):
    bridge = request.app.state.tsf_bridge
    mounted = request.scope.get("fwmigrate.browser_mount")
    if bridge is None or not mounted:
        return error_json(400, "A TSF (.zip, .tgz, .tar.gz) file is required.")
    from fwmigrate.application.tsf.ingestion import TsfBusyError

    form = request.scope.get("fwmigrate.browser_form") or {}
    try:
        payload = bridge["start_upload"](
            str(form.get("filename") or ""),
            owner=session_id_from(request),
            mounted_path=Path(mounted),
            progress=request.scope.get("fwmigrate.browser_progress"),
        )
        return JSONResponse(content=payload, status_code=202)
    except TsfBusyError as exc:
        return error_json(429, str(exc), error_code="tsf_busy", headers={"Retry-After": "5"})
    except (RuntimeError, OSError):
        return error_json(500, "Failed to open TSF archive.")


@router.get("/api/tsf/download")
async def tsf_download(request: Request, session_id: str = "", path: str = ""):
    bridge = request.app.state.tsf_bridge
    if bridge is None:
        return error_json(503, "TSF service is unavailable.")
    resolved, download_name, readers = bridge["resolve_download"](session_id, path, caller=session_id_from(request))
    handle = None
    try:
        handle = open(resolved, "rb")
    except BaseException:
        readers.close()
        raise
    safe_name = os.path.basename(download_name or "download")
    return StreamingResponse(
        iter_stream_and_close(handle, on_close=(readers.close if isinstance(readers, ExitStack) else None)),
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{safe_name}"'},
    )
