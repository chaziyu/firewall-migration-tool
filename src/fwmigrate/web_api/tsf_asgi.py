"""FastAPI router for Domain 7: all remaining /api/tsf/* archive exploration routes."""

from __future__ import annotations

from contextlib import ExitStack, contextmanager
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict

from fwmigrate.application.errors import AccessDeniedError, ValidationError
from fwmigrate.web_asgi import dependencies_from, session_id_from
from fwmigrate.web_support.asgi_transport import (
    acquire_export_permit,
    error_json,
    is_multipart_request,
    mounted_file_from,
    stream_artifact_response,
    stream_file_response,
)

router = APIRouter()


class TsfPayload(BaseModel):
    model_config = ConfigDict(extra="allow")
    session_id: str = ""


def _ctx(request: Request) -> dict[str, Any]:
    bridge = request.app.state.tsf_bridge
    if bridge is None:
        raise ValidationError("TSF service is unavailable.")
    return bridge["context"]()


def _check_export_format(request: Request, fmt: str) -> None:
    allowed = request.app.state.config.get("TSF_EXPORT_FORMATS", ())
    if fmt.lower() not in allowed:
        raise ValidationError("This export format is not available in this runtime.")


@contextmanager
def _pin_session(request: Request, ctx: dict[str, Any], session_id: str, *, touch: bool = True, pin: bool = True):
    if session_id:
        caller = session_id_from(request)
        with ctx["lock"]:
            owner = ctx["session_owners"].get(session_id)
        if owner is not None and owner != caller:
            raise AccessDeniedError("Access denied for this TSF session.")
        if touch:
            ctx["sessions"].touch_session(session_id, owner=owner)
    if pin and session_id:
        with ctx["sessions"].pin_session(session_id):
            yield
    else:
        yield


def _require_scan_owner(request: Request, ctx: dict[str, Any], scan_id: str) -> None:
    if not scan_id:
        return
    caller = session_id_from(request)
    with ctx["lock"]:
        owner = ctx["scan_owners"].get(scan_id)
    if owner is not None and owner != caller:
        raise AccessDeniedError("Access denied for this TSF scan.")


@router.post("/api/tsf/open-local")
async def tsf_open_local(request: Request, data: TsfPayload):
    consume = request.scope.get("fwmigrate.consume_tsf_file")
    if (
        request.app.state.config.get("BROWSER_RUNTIME")
        or request.app.state.config.get("WEB_MODE") != "local"
        or not request.scope.get("fwmigrate.authenticated_desktop")
        or not callable(consume)
    ):
        return error_json(403, "Native TSF file selection is unavailable.")
    token = data.model_dump().get("file_token")
    selected = consume(token) if isinstance(token, str) and len(token) == 32 else None
    if selected is None:
        return error_json(400, "TSF selection expired or changed. Select the archive again.")
    ctx = _ctx(request)
    bridge = request.app.state.tsf_bridge
    payload = bridge["start_upload"](selected[0].name, owner=session_id_from(request), mounted_path=selected[0])
    del ctx
    return JSONResponse(content=payload, status_code=202)


@router.post("/api/tsf/upload")
async def tsf_upload(request: Request):
    bridge = request.app.state.tsf_bridge
    if bridge is None:
        return error_json(400, "A TSF (.zip, .tgz, .tar.gz) file is required.")
    from fwmigrate.application.tsf.ingestion import TsfBusyError

    mount = mounted_file_from(request)
    if mount is not None:
        path, form = mount
        try:
            payload = bridge["start_upload"](
                str(form.get("filename") or ""),
                owner=session_id_from(request),
                mounted_path=Path(path),
                progress=request.scope.get("fwmigrate.browser_progress"),
            )
            return JSONResponse(content=payload, status_code=202)
        except TsfBusyError as exc:
            return error_json(429, str(exc), error_code="tsf_busy", headers={"Retry-After": "5"})
        except (RuntimeError, OSError):
            return error_json(500, "Failed to open TSF archive.")

    if not is_multipart_request(request):
        return error_json(400, "A TSF (.zip, .tgz, .tar.gz) file is required.")
    form = await request.form()
    upload = form.get("file")
    if upload is None or not hasattr(upload, "read"):
        return error_json(400, "A TSF (.zip, .tgz, .tar.gz) file is required.")
    filename = str(getattr(upload, "filename", None) or form.get("filename") or "")
    try:
        payload = bridge["start_upload"](
            filename,
            owner=session_id_from(request),
            stream=upload.file,
        )
        return JSONResponse(content=payload, status_code=202)
    except TsfBusyError as exc:
        return error_json(429, str(exc), error_code="tsf_busy", headers={"Retry-After": "5"})
    except (RuntimeError, OSError):
        return error_json(500, "Failed to open TSF archive.")
    finally:
        await upload.close()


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


@router.get("/api/tsf/progress/{job_id}")
async def tsf_progress(request: Request, job_id: str):
    ctx = _ctx(request)
    caller = session_id_from(request)
    with ctx["lock"]:
        owner = ctx["job_owners"].get(job_id)
    if owner is not None and owner != caller:
        raise AccessDeniedError("Access denied for this TSF job.")
    prog = ctx["job_tracker"].get_job(job_id)
    tsf_sid = prog.get("session_id")
    if tsf_sid:
        sessions = ctx["sessions"]
        with ctx["lock"]:
            owner = ctx["job_owners"].get(job_id) or caller
            if tsf_sid in sessions.active_sessions:
                ctx["session_info"].setdefault(tsf_sid, {"filename": prog.get("filename"), "skipped_count": prog.get("skipped_count", 0)})
            if owner and tsf_sid in sessions.active_sessions:
                ctx["session_owners"].setdefault(tsf_sid, owner)
        sessions.set_owner(tsf_sid, owner)
    return prog


@router.get("/api/tsf/status")
async def tsf_status(request: Request, session_id: str = ""):
    ctx = _ctx(request)
    with _pin_session(request, ctx, session_id, touch=False):
        return ctx["sessions"].get_status(session_id)


@router.get("/api/tsf/files")
async def tsf_files(request: Request, session_id: str = ""):
    ctx = _ctx(request)
    with _pin_session(request, ctx, session_id):
        return ctx["sessions"].list_files(session_id)


@router.get("/api/tsf/tree")
async def tsf_tree(request: Request, session_id: str = "", path: str = ""):
    ctx = _ctx(request)
    with _pin_session(request, ctx, session_id):
        return ctx["sessions"].list_tree(session_id, path)


@router.get("/api/tsf/file")
async def tsf_file(request: Request, session_id: str = "", path: str = "", page: int = 0, jump_line: int = 0):
    ctx = _ctx(request)
    with _pin_session(request, ctx, session_id):
        return ctx["sessions"].preview_file(session_id, path, page=max(0, page), jump_line=max(0, jump_line))


@router.get("/api/tsf/file/search")
async def tsf_file_search(request: Request, session_id: str = "", path: str = "", q: str = "", max_matches: int = 200):
    from fwmigrate.application.tsf.search import search_tsf_file

    ctx = _ctx(request)
    with _pin_session(request, ctx, session_id):
        return search_tsf_file(ctx["sessions"].require_index(session_id), path, query=q, max_matches=max(1, min(500, max_matches)))


@router.get("/api/tsf/search")
async def tsf_search(request: Request, session_id: str = "", mode: str = "filename", q: str = ""):
    from fwmigrate.application.tsf.search import search_tsf_archive

    ctx = _ctx(request)
    with _pin_session(request, ctx, session_id):
        return search_tsf_archive(ctx["sessions"].require_index(session_id), mode=mode, query=q)


@router.delete("/api/tsf/session/{session_id}")
async def tsf_delete_session(request: Request, session_id: str):
    ctx = _ctx(request)
    with _pin_session(request, ctx, session_id, pin=False):
        ctx["sessions"].delete_session(session_id)
    return {"success": True}


@router.post("/api/tsf/smart-search")
async def tsf_smart_search(request: Request, data: TsfPayload):
    from fwmigrate.application.tsf.search import smart_search_tsf

    payload = data.model_dump()
    ctx = _ctx(request)
    try:
        context = max(0, min(20, int(payload.get("context", 5))))
    except (TypeError, ValueError):
        context = 5
    with _pin_session(request, ctx, data.session_id):
        return smart_search_tsf(
            ctx["sessions"].require_index(data.session_id),
            query=str(payload.get("query") or ""),
            mode=str(payload.get("mode") or "Any keyword"),
            scope=str(payload.get("scope") or "All files"),
            path_filter=str(payload.get("path_filter") or ""),
            context=context,
        )


@router.post("/api/tsf/timeline")
async def tsf_timeline(request: Request, data: TsfPayload):
    from fwmigrate.application.tsf.investigation import investigate_incident

    payload = data.model_dump()
    ctx = _ctx(request)
    with _pin_session(request, ctx, data.session_id):
        return investigate_incident(
            ctx["sessions"].require_index(data.session_id),
            categories=payload.get("categories"),
            start=payload.get("start") or "",
            end=payload.get("end") or "",
            continuation=payload.get("continuation"),
            source=payload.get("source"),
        )


@router.post("/api/tsf/scenario")
async def tsf_scenario(request: Request, data: TsfPayload):
    from fwmigrate.application.tsf.investigation import investigate_log_scenario

    payload = data.model_dump()
    ctx = _ctx(request)
    with _pin_session(request, ctx, data.session_id):
        return investigate_log_scenario(
            ctx["sessions"].require_index(data.session_id),
            kind=payload.get("kind"),
            filters=payload.get("filters"),
            start=payload.get("start") or "",
            end=payload.get("end") or "",
            continuation=payload.get("continuation"),
            source=payload.get("source"),
        )


@router.get("/api/tsf/overview")
async def tsf_overview(request: Request, session_id: str = "", inspect: str = ""):
    from fwmigrate.application.tsf.overview import evaluate_tsf_overview

    ctx = _ctx(request)
    with _pin_session(request, ctx, session_id):
        return evaluate_tsf_overview(ctx["sessions"].require_index(session_id), inspect=inspect == "1")


@router.post("/api/tsf/coverage")
async def tsf_coverage(request: Request, data: TsfPayload):
    from fwmigrate.application.tsf.search import check_tsf_log_coverage

    ctx = _ctx(request)
    with _pin_session(request, ctx, data.session_id):
        return check_tsf_log_coverage(ctx["sessions"].require_index(data.session_id), continuation=data.model_dump().get("continuation"))


@router.get("/api/tsf/health")
async def tsf_health(request: Request, session_id: str = ""):
    from fwmigrate.application.tsf.health import evaluate_tsf_health

    ctx = _ctx(request)
    with _pin_session(request, ctx, session_id):
        return evaluate_tsf_health(ctx["sessions"].require_index(session_id))


@router.post("/api/tsf/health/export")
async def tsf_health_export(request: Request, data: TsfPayload):
    from fwmigrate.application.tsf.export import export_tsf_health_report

    payload = data.model_dump()
    fmt = str(payload.get("format") or "excel")
    _check_export_format(request, fmt)
    release, busy = acquire_export_permit(request)
    if busy is not None:
        return busy
    try:
        ctx = _ctx(request)
        with _pin_session(request, ctx, data.session_id):
            artifact = export_tsf_health_report(ctx["sessions"].require_index(data.session_id), fmt=fmt, customer=str(payload.get("customer") or ""))
        return stream_artifact_response(request, artifact, on_close=release)
    except BaseException:
        release()
        raise


@router.post("/api/tsf/tac/preflight")
async def tsf_tac_preflight(request: Request, data: TsfPayload):
    from fwmigrate.application.tsf.export import preflight_tsf_tac_evidence

    ctx = _ctx(request)
    with _pin_session(request, ctx, data.session_id):
        return preflight_tsf_tac_evidence(ctx["sessions"].require_index(data.session_id), data.model_dump().get("evidence", []))


@router.post("/api/tsf/tac/export")
async def tsf_tac_export(request: Request, data: TsfPayload):
    from fwmigrate.application.tsf.export import export_tsf_tac_report

    payload = data.model_dump()
    _check_export_format(request, str(payload.get("format") or "excel"))
    release, busy = acquire_export_permit(request)
    if busy is not None:
        return busy
    try:
        ctx = _ctx(request)
        with _pin_session(request, ctx, data.session_id):
            with ctx["lock"]:
                info = dict(ctx["session_info"].get(data.session_id, {}))
            artifact = export_tsf_tac_report(ctx["sessions"].require_index(data.session_id), payload, info)
        return stream_artifact_response(request, artifact, on_close=release)
    except BaseException:
        release()
        raise


@router.post("/api/tsf/network/investigate")
async def tsf_network_investigate(request: Request, data: TsfPayload):
    from fwmigrate.application.tsf.network import investigate_network

    ctx = _ctx(request)
    with _pin_session(request, ctx, data.session_id):
        return investigate_network(ctx["sessions"].require_index(data.session_id), data.model_dump())


@router.get("/api/tsf/configuration")
async def tsf_configuration(request: Request, session_id: str = ""):
    from fwmigrate.application.tsf.configuration import configuration_catalog

    ctx = _ctx(request)
    with _pin_session(request, ctx, session_id):
        return {"success": True, **configuration_catalog(ctx["sessions"].require_index(session_id), dependencies_from(request).max_source_bytes)}


@router.post("/api/tsf/configuration/open")
async def tsf_configuration_open(request: Request, data: TsfPayload):
    from fwmigrate.application.tsf.configuration import open_configuration

    ctx = _ctx(request)
    with _pin_session(request, ctx, data.session_id):
        try:
            return open_configuration(ctx["sessions"].require_index(data.session_id), data.model_dump().get("path"), dependencies_from(request), session_id_from(request))
        except (ValueError, SyntaxError) as exc:
            raise ValidationError("Invalid running configuration XML.") from exc


@router.post("/api/tsf/configuration/compare")
async def tsf_configuration_compare(request: Request, data: TsfPayload):
    from fwmigrate.application.tsf.configuration import compare_configurations

    payload = data.model_dump()
    first, second = data.session_id, str(payload.get("comparison_session_id") or "")
    if first == second:
        raise ValidationError("Select two separate TSF sessions.")
    ctx = _ctx(request)
    with _pin_session(request, ctx, first), _pin_session(request, ctx, second):
        try:
            return compare_configurations(
                ctx["sessions"].require_index(first), payload.get("path"),
                ctx["sessions"].require_index(second), payload.get("comparison_path"),
                dependencies_from(request), session_id_from(request),
            )
        except (ValueError, SyntaxError) as exc:
            raise ValidationError("Invalid running configuration XML.") from exc


@router.post("/api/tsf/events/search")
async def tsf_events_search(request: Request, data: TsfPayload):
    from fwmigrate.application.tsf.search import search_tsf_events

    payload = data.model_dump()
    ctx = _ctx(request)
    with _pin_session(request, ctx, data.session_id):
        return search_tsf_events(
            ctx["sessions"].require_index(data.session_id),
            path_filter=str(payload.get("path_filter") if payload.get("path_filter") is not None else "show_log_system"),
            query=str(payload.get("query") if payload.get("query") is not None else "critical,error,warning,failed"),
            from_ts=payload.get("from_ts"), to_ts=payload.get("to_ts"), levels=payload.get("levels"), cursor=payload.get("cursor"),
        )


@router.post("/api/tsf/logs/analyze")
async def tsf_logs_analyze(request: Request):
    ctx = _ctx(request)
    owner = session_id_from(request)
    mount = mounted_file_from(request)
    if mount is not None:
        path, form = mount
        sid = str(form.get("session_id") or "")
        with _pin_session(request, ctx, sid):
            with open(path, "rb") as stream:
                result = ctx["log_service"].analyze_uploaded_stream(
                    filename=str(form.get("filename") or "logs.txt"),
                    stream=stream,
                    max_upload_mb=int(request.app.state.config["MAX_UPLOAD_MB"]),
                    session_id=sid,
                )
    elif is_multipart_request(request):
        form = await request.form()
        upload = form.get("file")
        if upload is None or not hasattr(upload, "read"):
            return error_json(400, "A log file or TSF session path is required.")
        sid = str(form.get("session_id") or "")
        filename = str(getattr(upload, "filename", None) or form.get("filename") or "logs.txt")
        try:
            with _pin_session(request, ctx, sid):
                result = ctx["log_service"].analyze_uploaded_stream(
                    filename=filename,
                    stream=upload.file,
                    max_upload_mb=int(request.app.state.config["MAX_UPLOAD_MB"]),
                    session_id=sid,
                )
        finally:
            await upload.close()
    else:
        try:
            raw_json = await request.json()
        except Exception:
            return error_json(400, "A log file or TSF session path is required.")
        if not isinstance(raw_json, dict):
            return error_json(400, "A log file or TSF session path is required.")
        data = TsfPayload.model_validate(raw_json)
        if data is None:
            return error_json(400, "Invalid log analysis request.")
        payload = data.model_dump()
        with _pin_session(request, ctx, data.session_id):
            result = ctx["log_service"].analyze_session_file(
                data.session_id,
                str(payload.get("rel_path") or ""),
                start=payload.get("start") if payload.get("start") is not None else "",
                end=payload.get("end") if payload.get("end") is not None else "",
                cursor=payload.get("cursor"),
            )
    if owner and result.get("scan_id"):
        with ctx["lock"]:
            ctx["scan_owners"][result["scan_id"]] = owner
    return result


@router.get("/api/tsf/logs/rows")
async def tsf_logs_rows(
    request: Request,
    scan_id: str = "",
    categories: str | None = None,
    levels: str | None = None,
    q: str = "",
    view: str = "timeline",
    page: int = 1,
    page_size: int | None = None,
):
    ctx = _ctx(request)
    _require_scan_owner(request, ctx, scan_id)
    v = view.strip().lower()
    cats = set(categories.split(",")) if categories not in (None, "") else (set() if categories == "" else None)
    lvls = set(levels.split(",")) if levels not in (None, "") else (set() if levels == "" else None)
    size = max(1, min(500, page_size if page_size is not None else (250 if v == "timeline" else 100)))
    return ctx["log_service"].query_rows(scan_id, categories=cats, levels=lvls, query=q, view=v, page=max(1, page), page_size=size)


@router.post("/api/tsf/logs/export")
async def tsf_logs_export(request: Request, data: TsfPayload):
    from fwmigrate.application.tsf.export import export_tsf_diagnostic_report

    payload = data.model_dump()
    fmt = str(payload.get("format") or "excel")
    _check_export_format(request, fmt)
    release, busy = acquire_export_permit(request)
    if busy is not None:
        return busy
    try:
        ctx = _ctx(request)
        scan_id = str(payload.get("scan_id") or "")
        _require_scan_owner(request, ctx, scan_id)
        rows = ctx["log_service"].get_scan_rows(scan_id)
        cats = set(payload["categories"]) if isinstance(payload.get("categories"), list) else None
        lvls = set(payload["levels"]) if isinstance(payload.get("levels"), list) else None
        artifact = export_tsf_diagnostic_report(
            rows, categories=cats, levels=lvls, query=str(payload.get("query") or ""),
            fmt=fmt, customer=str(payload.get("customer") or ""), content=payload.get("content", "findings"),
        )
        return stream_artifact_response(request, artifact, on_close=release)
    except BaseException:
        release()
        raise
