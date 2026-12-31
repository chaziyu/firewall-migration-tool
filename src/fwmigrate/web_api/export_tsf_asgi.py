"""FastAPI router for Excel streaming export and TSF upload/download routes."""

from __future__ import annotations

from contextlib import ExitStack
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict

from fwmigrate.application.contracts import SourceInput
from fwmigrate.application.errors import SourceDecodeError, SourceLimitError
from fwmigrate.application.source.intake import SourceIntakeService
from fwmigrate.infrastructure.artifact_storage import artifact_file_for_app
from fwmigrate.source_reporting import ExcelExportProfile, ExcelExportUnavailableError
from fwmigrate.source_reporting.options import ExcelReportLimitError
from fwmigrate.web_asgi import dependencies_from, session_id_from
from fwmigrate.web_support.asgi_transport import (
    acquire_export_permit,
    error_json,
    mounted_file_from,
    stream_artifact_response,
    stream_file_response,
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
    release_export, busy = acquire_export_permit(request)
    if busy is not None:
        return busy
    output = None
    try:
        try:
            profile = ExcelExportProfile(data.excel_profile)
        except (TypeError, ValueError):
            release_export()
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
        output = artifact_file_for_app(request.app.state.host_app)
        from fwmigrate.application.source.export import SourceExportService

        artifact = SourceExportService(deps).export_excel(entry, profile=profile, output=output)
        output = None  # Ownership transferred to stream_artifact_response.
        return stream_artifact_response(request, artifact, on_close=release_export)
    except ExcelReportLimitError:
        if output is not None:
            output.close()
        release_export()
        return error_json(422, "Report exceeds Excel worksheet limits. Reduce the source scope and retry.")
    except ExcelExportUnavailableError:
        if output is not None:
            output.close()
        release_export()
        return error_json(503, "Excel export is unavailable for this source.")
    except KeyError:
        if output is not None:
            output.close()
        release_export()
        return error_json(422, "Vendor-native Excel is not available")
    except BaseException:
        if output is not None:
            output.close()
        release_export()
        raise


@router.post("/api/tsf/upload")
async def tsf_upload(request: Request):
    bridge = request.app.state.tsf_bridge
    mount = mounted_file_from(request)
    if bridge is None or mount is None:
        return error_json(400, "A TSF (.zip, .tgz, .tar.gz) file is required.")
    from fwmigrate.application.tsf.ingestion import TsfBusyError

    path, form = mount
    try:
        payload = bridge["start_upload"](
            str(form.get("filename") or ""),
            owner=session_id_from(request),
            mounted_path=path,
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
    try:
        return stream_file_response(
            resolved,
            filename=download_name,
            on_close=(readers.close if isinstance(readers, ExitStack) else None),
        )
    except BaseException:
        readers.close()
        raise
