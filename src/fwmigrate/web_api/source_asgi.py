"""FastAPI router for Domain 2: source preview, sections, object analysis, and lifecycle."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict

from fwmigrate.application.contracts import SourceInput
from fwmigrate.application.errors import SourceDecodeError, SourceLimitError
from fwmigrate.application.source.intake import (
    SourceIntakeService,
    VendorAutoDetectError,
    detect_source_vendor,
)
from fwmigrate.web_asgi import dependencies_from, session_id_from
from fwmigrate.web_support.asgi_transport import (
    error_json,
    json_fast_response,
    mounted_file_from,
    read_mounted_file,
    read_source_upload_or_mount,
    run_blocking,
)
from fwmigrate.web_support.reporting import ConfigurationDecodeError, SourceSizeError, _parse_bool

router = APIRouter()


class SourcePayload(BaseModel):
    model_config = ConfigDict(extra="allow")
    source_vendor: str | None = None
    source: dict[str, Any] | None = None
    source_digest: str | None = None
    source_name: str | None = None
    evidence_id: str | None = None


def _analyze(
    request: Request,
    payload: dict[str, Any],
    vendor: str,
    *,
    raw_bytes: bytes | None = None,
    filename: str | None = None,
    use_cache: bool = True,
):
    deps = dependencies_from(request)
    source_input = SourceInput(
        vendor=vendor,
        evidence=payload.get("source"),
        raw_bytes=raw_bytes,
        filename=filename,
        source_digest=payload.get("source_digest"),
        source_name=payload.get("source_name"),
        session_id=session_id_from(request),
        use_cache=use_cache,
        max_bytes=int(deps.max_source_bytes),
        evidence_id=payload.get("evidence_id"),
    )
    try:
        return SourceIntakeService(deps).analyze(source_input), deps
    except SourceLimitError as exc:
        raise SourceSizeError(str(exc)) from exc
    except SourceDecodeError as exc:
        raise ConfigurationDecodeError(str(exc)) from exc


@router.post("/api/preview")
async def preview_source(request: Request):
    deps = dependencies_from(request)
    uploaded = await read_source_upload_or_mount(request, max_bytes=int(deps.max_source_bytes))
    if uploaded is None:
        return error_json(400, "A configuration file is required")
    raw_bytes, filename, form = uploaded
    source_vendor = str(form.get("source_vendor") or "fortigate")
    try:
        if source_vendor.strip().lower() == "auto":
            sample = raw_bytes[:16384].decode("utf-8", errors="replace")
            source_vendor = detect_source_vendor(sample, filename)
        vendor_id = deps.source_reporters.get(source_vendor).vendor_id
        def _exec():
            entry, deps_local = _analyze(request, {}, vendor_id, raw_bytes=raw_bytes, filename=filename, use_cache=True)
            from fwmigrate.application.source.preview import SourcePreviewService

            return SourcePreviewService(deps_local).build_preview(entry, defer_details=_parse_bool(form.get("defer_details")))

        return json_fast_response(await run_blocking(request, _exec))
    except VendorAutoDetectError as exc:
        return error_json(400, str(exc))
    except KeyError:
        return error_json(400, "Unsupported source vendor")


@router.post("/api/preview/section")
async def preview_section(request: Request, data: SourcePayload):
    payload = data.model_dump(exclude_none=True)
    vendor, section = payload.get("source_vendor"), payload.get("section")
    identity_id = payload.get("identity_object_id")
    relationship_id = payload.get("relationship_object_id")
    if payload.get("prefetch") is True:
        return error_json(409, "Speculative loading is no longer supported")
    from fwmigrate.application.source.preview import SourcePreviewService, is_supported_preview_section

    def _exec_section():
        entry, deps = _analyze(request, payload, vendor, use_cache=True)
        service = SourcePreviewService(deps)
        if relationship_id is not None:
            return service.policy_relationships(entry, section, relationship_id)
        if identity_request:
            return service.identity_references(entry, section, identity_id)
        if "page" in payload:
            return service.build_section_page(entry, section, payload["page"])
        return service.build_section(entry, section)

    if relationship_id is not None:
        from fwmigrate.source_reporting.policy_relationships import supported_relationship_section

        if (
            identity_id is not None
            or not supported_relationship_section(vendor, section)
            or not isinstance(relationship_id, str)
            or len(relationship_id) != 64
            or any(ch not in "0123456789abcdef" for ch in relationship_id)
        ):
            return error_json(400, "Unsupported relationship request")
        return json_fast_response(await run_blocking(request, _exec_section))

    identity_request = (
        vendor in ("fortigate", "palo_alto")
        and isinstance(section, str)
        and isinstance(identity_id, str)
        and len(identity_id) == 41
        and identity_id.startswith("identity-")
    )
    if (identity_id is not None and not identity_request) or (
        identity_id is None and not is_supported_preview_section(vendor, section)
    ):
        return error_json(400, "Unsupported preview section")
    return json_fast_response(await run_blocking(request, _exec_section))


@router.post("/api/source-objects/analysis")
async def analyze_source_objects(request: Request, data: SourcePayload):
    payload = data.model_dump()
    vendor = payload.get("source_vendor")
    analysis_type = payload.get("analysis_type")
    if vendor not in ("fortigate", "palo_alto", "checkpoint"):
        return error_json(400, "Object analysis supports FortiGate, Palo Alto and Check Point sources")
    if analysis_type not in ("duplicates", "overlaps", "usage", "migration_readiness"):
        return error_json(400, "Unsupported object analysis")
    if any(type(payload.get(k, 0)) is not int for k in ("limit", "offset", "reference_offset")):
        return error_json(400, "Invalid analysis pagination")
    if any(not isinstance(payload.get(k, ""), str) for k in ("scope", "family", "filter", "sort", "search", "focus", "parent", "export")):
        return error_json(400, "Invalid analysis filters")
    try:
        from fwmigrate.application.source.analysis import SourceAnalysisService

        def _exec():
            entry, deps_local = _analyze(request, payload, vendor, use_cache=True)
            return SourceAnalysisService(deps_local).analyze_objects(
                entry, analysis_type, offset=payload.get("offset", 0), limit=payload.get("limit", 50), options=payload,
            )

        result = await run_blocking(request, _exec)
        if "content" in result:
            return Response(content=result["content"], media_type=result["mime"])
        return json_fast_response(result)
    except OverflowError:
        return error_json(400, "Narrow the filters to export at most 1,048,575 results.")


@router.get("/api/lifecycle")
async def evaluate_lifecycle(
    request: Request,
    vendor: str = "",
    model: str = "",
    firmware: str = "",
    version: str = "",
    exact: str | None = None,
):
    from fwmigrate.application.source.analysis import SourceAnalysisService

    is_exact = True if exact is None else _parse_bool(exact)
    try:
        return SourceAnalysisService(dependencies_from(request)).evaluate_lifecycle(
            vendor.strip().lower(), model=model, firmware=firmware, version=version, is_exact=is_exact,
        )
    except ValueError:
        return error_json(400, "Unsupported lifecycle vendor")


async def _run_where_used(request: Request, data: SourcePayload, forced_vendor: str | None = None):
    payload = data.model_dump()
    vendor = (forced_vendor or payload.get("source_vendor") or "").strip().lower()
    if vendor not in {"fortigate", "palo_alto", "juniper_srx", "cisco_asa", "cisco_ftd"}:
        return error_json(400, "Unsupported where-used vendor")
    query = payload.get("query")
    if not isinstance(query, str) or not query.strip():
        return error_json(400, "Search query is required")
    evidence = payload.get("source")
    if vendor == "cisco_ftd" and isinstance(evidence, dict) and evidence.get("format") == "fmc-backup-session-v1":
        from fwmigrate.collection.contracts import CollectionError

        workspace = request.app.state.extensions.get("fmc_backup_workspace")
        if workspace is None:
            return error_json(400, "FMC workspace expired.")
        try:
            result = await run_blocking(
                request,
                workspace.search,
                session_id_from(request),
                evidence.get("backup_id"),
                evidence.get("backup_revision_token"),
                query,
            )
        except CollectionError as exc:
            return error_json(400, str(exc))
        return {"success": True, **result}
    from fwmigrate.application.source.analysis import SourceAnalysisService

    def _exec():
        entry, deps = _analyze(request, payload, vendor, use_cache=True)
        return {"success": True, **SourceAnalysisService(deps).search_where_used(entry, query)}

    return json_fast_response(await run_blocking(request, _exec))


@router.post("/api/source/where-used")
async def source_where_used(request: Request, data: SourcePayload):
    return await _run_where_used(request, data)


@router.post("/api/fg/where-used")
async def fg_where_used(request: Request, data: SourcePayload):
    return await _run_where_used(request, data, "fortigate")


@router.post("/api/pa/where-used")
async def pa_where_used(request: Request, data: SourcePayload):
    return await _run_where_used(request, data, "palo_alto")


@router.post("/api/collection/snapshot/import")
async def import_collection_snapshot(request: Request):
    from fwmigrate.application.collection.snapshot import SnapshotImportService
    from fwmigrate.collection.snapshot import MAX_BYTES

    mount = mounted_file_from(request)
    if mount is not None:
        path, _ = mount
        raw = read_mounted_file(path, max_bytes=MAX_BYTES)
    else:
        buf = bytearray()
        async for chunk in request.stream():
            if len(buf) + len(chunk) > MAX_BYTES + 1:
                raise SourceSizeError("Snapshot exceeds the size limit.")
            buf.extend(chunk)
        raw = bytes(buf)
    try:
        return SnapshotImportService(dependencies_from(request)).import_snapshot(raw, session_id=session_id_from(request))
    except SourceLimitError as exc:
        raise SourceSizeError(str(exc)) from exc
    except ValueError:
        return error_json(400, "Invalid or unsupported collection snapshot.")


def _check_live_collection_allowed(request: Request) -> None:
    from fwmigrate.web_support.request_controls import is_live_access_allowed

    remote_addr = request.client.host if request.client else None
    host_header = request.headers.get("host") or request.url.netloc
    if not is_live_access_allowed(
        request.app.state.config, remote_addr=remote_addr, host_url=f"{request.url.scheme}://{host_header}/",
    ):
        raise PermissionError("Remote live collection is disabled on this server.")


async def _require_collection_request(request: Request):
    from fwmigrate.application.contracts import CollectionRequest

    _check_live_collection_allowed(request)
    try:
        data = await request.json()
    except Exception:
        raise ValueError("Invalid collection request.")
    if not isinstance(data, dict):
        raise ValueError("Invalid collection request.")
    return CollectionRequest(vendor=data.get("vendor"), params=data.get("connection") or {})


@router.post("/api/collection/test")
async def test_collection_connection(request: Request):
    from fwmigrate.application.collection.connection import CollectionConnectionService

    try:
        req = await _require_collection_request(request)
        return CollectionConnectionService(dependencies_from(request)).test_connection(req)
    except PermissionError:
        return error_json(403, "Remote live collection is disabled on this server.")
    except ValueError:
        return error_json(400, "Invalid collection request.")


@router.post("/api/collection/discover")
async def discover_collection_targets(request: Request):
    from fwmigrate.application.collection.connection import CollectionConnectionService

    try:
        req = await _require_collection_request(request)
        return CollectionConnectionService(dependencies_from(request)).discover_targets(req)
    except PermissionError:
        return error_json(403, "Remote live collection is disabled on this server.")
    except ValueError as exc:
        msg = str(exc) if "Target discovery is not supported" in str(exc) else "Invalid collection request."
        return error_json(400, msg)


@router.post("/api/collection/collect")
async def collect_configuration(request: Request):
    from fwmigrate.application.collection.collect import CollectionService

    try:
        req = await _require_collection_request(request)
        return CollectionService(dependencies_from(request)).collect(req, session_id=session_id_from(request))
    except PermissionError:
        return error_json(403, "Remote live collection is disabled on this server.")
    except ValueError:
        return error_json(400, "Invalid collection request.")


@router.post("/api/extract/excel")
async def extract_excel(request: Request):
    from fwmigrate.application.source.export import SourceExportService
    from fwmigrate.infrastructure.artifact_storage import artifact_file_for_app
    from fwmigrate.source_reporting import ExcelExportProfile, ExcelExportUnavailableError
    from fwmigrate.source_reporting.options import ExcelReportLimitError
    from fwmigrate.web_support.asgi_transport import acquire_export_permit, stream_artifact_response

    release_export, busy = acquire_export_permit(request)
    if busy is not None:
        return busy
    output = None
    try:
        deps = dependencies_from(request)
        uploaded = await read_source_upload_or_mount(request, max_bytes=int(deps.max_source_bytes))
        raw_bytes = None
        filename = None
        if uploaded is not None:
            raw_bytes, filename, payload = uploaded
        else:
            try:
                raw_json = await request.json()
            except Exception:
                release_export()
                return error_json(400, "Invalid request")
            if not isinstance(raw_json, dict):
                release_export()
                return error_json(400, "Invalid request")
            payload = raw_json
        try:
            profile = ExcelExportProfile(payload.get("excel_profile") or "fast")
        except (TypeError, ValueError):
            release_export()
            return error_json(400, "excel_profile must be one of: fast, full")
        vendor = deps.source_reporters.get(payload.get("source_vendor") or "fortigate").vendor_id

        def _build_excel():
            nonlocal output
            entry, deps_local = _analyze(request, payload, vendor, raw_bytes=raw_bytes, filename=filename, use_cache=True)
            output = artifact_file_for_app(request.app.state)
            artifact_local = SourceExportService(deps_local).export_excel(entry, profile=profile, output=output)
            output = None
            return artifact_local

        artifact = await run_blocking(request, _build_excel)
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
