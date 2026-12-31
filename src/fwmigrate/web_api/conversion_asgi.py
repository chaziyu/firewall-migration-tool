"""FastAPI router for Domain 5: unified offline configuration conversion API."""

from __future__ import annotations

import threading
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict

from fwmigrate.application.errors import ConflictError, NotFoundError, ValidationError
from fwmigrate.infrastructure.artifact_storage import artifact_file_for_app
from fwmigrate.web_api.source_asgi import _analyze
from fwmigrate.web_asgi import session_id_from
from fwmigrate.web_support.asgi_transport import (
    acquire_export_permit,
    error_json,
    stream_artifact_response,
)

router = APIRouter()
_ENGINE_LOCK = threading.Lock()


class ConversionStartRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source_id: str | None = None
    evidence_id: str | None = None
    source_digest: str | None = None
    source_name: str | None = None
    source: dict[str, Any] | None = None
    pair: str = ""
    scope: str = "full"
    options: dict[str, Any] | None = None


class ConversionPatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    revision: int
    scope: str | None = None
    options: dict[str, Any] | None = None


def _engine(request: Request):
    host_app = request.app.state.host_app
    engine = host_app.extensions.get("conversion_engine")
    if engine is not None:
        return engine
    with _ENGINE_LOCK:
        engine = host_app.extensions.get("conversion_engine")
        if engine is None:
            from fwmigrate.conversion.builtin import register_builtin_conversion_pairs
            from fwmigrate.conversion.cache import ConversionCache
            from fwmigrate.conversion.engine import ConversionEngine
            from fwmigrate.conversion.registry import conversion_pairs

            register_builtin_conversion_pairs()
            engine = ConversionEngine(registry=conversion_pairs, cache=ConversionCache())
            host_app.extensions["conversion_engine"] = engine
        return engine


def _resolve_entry(request: Request, payload: dict[str, Any], source_vendor: str):
    source_id = payload.get("source_id") or payload.get("evidence_id")
    src_payload: dict[str, Any] = {}
    if source_id:
        src_payload["evidence_id"] = source_id
    if payload.get("source_digest"):
        src_payload["source_digest"] = payload["source_digest"]
    if payload.get("source_name"):
        src_payload["source_name"] = payload["source_name"]
    if payload.get("source") is not None:
        src_payload["source"] = payload["source"]
    if not src_payload.get("evidence_id") and not src_payload.get("source_digest") and src_payload.get("source") is None:
        raise ValidationError("A valid source_id or source payload is required")
    entry, _ = _analyze(request, src_payload, source_vendor, use_cache=True)
    return entry


def _conv_error(exc: Exception) -> JSONResponse:
    if isinstance(exc, NotFoundError):
        return error_json(404, str(exc))
    if isinstance(exc, ConflictError):
        return error_json(409, str(exc))
    if isinstance(exc, (ValidationError, ValueError, TypeError)):
        return error_json(400, str(exc))
    return error_json(500, "Conversion request failed")


@router.get("/api/conversion/pairs")
async def conversion_list_pairs(request: Request, source_vendor: str | None = None):
    return {"success": True, "pairs": _engine(request).list_pairs(source_vendor=source_vendor)}


@router.post("/api/conversion")
async def conversion_start(request: Request, data: ConversionStartRequest):
    engine = _engine(request)
    if not data.pair.strip():
        return error_json(400, "A valid 'pair' identifier is required")
    try:
        reg = engine.registry.get_pair(data.pair)
    except KeyError:
        return error_json(404, f"Conversion pair '{data.pair}' is not supported")
    try:
        entry = _resolve_entry(request, data.model_dump(), reg.source_vendor)
        conv = engine.convert(
            entry, pair_id=reg.pair_id, scope=data.scope, options=data.options, session_id=session_id_from(request),
        )
        return JSONResponse(content=conv.to_response(), status_code=201)
    except Exception as exc:
        return _conv_error(exc)


@router.patch("/api/conversion/{conversion_id}")
async def conversion_patch(request: Request, conversion_id: str, data: ConversionPatchRequest):
    if data.revision < 1:
        return error_json(400, "A positive integer 'revision' is required")
    session_id = session_id_from(request)
    engine = _engine(request)
    try:
        existing = engine.get_session(conversion_id, session_id=session_id)
        entry = _resolve_entry(
            request, {"evidence_id": existing.source_id, "source_digest": existing.source_digest}, existing.source_vendor,
        )
        conv = engine.update(
            conversion_id, expected_revision=data.revision, entry=entry,
            scope=data.scope, options=data.options, session_id=session_id,
        )
        return conv.to_response()
    except Exception as exc:
        return _conv_error(exc)


@router.get("/api/conversion/{conversion_id}/result")
async def conversion_result(request: Request, conversion_id: str):
    try:
        return _engine(request).get_result(conversion_id, session_id=session_id_from(request))
    except Exception as exc:
        return _conv_error(exc)


@router.get("/api/conversion/{conversion_id}/cli")
async def conversion_cli(request: Request, conversion_id: str, revision: int | None = None):
    if revision is None:
        return error_json(400, "A valid revision is required")
    try:
        out = _engine(request).get_output(conversion_id, expected_revision=revision, session_id=session_id_from(request))
        return {"conversion_id": out.conversion_id, "revision": out.revision, "commands": out.commands}
    except Exception as exc:
        return _conv_error(exc)


@router.get("/api/conversion/{conversion_id}/export")
async def conversion_export(
    request: Request,
    conversion_id: str,
    format: str = "commands",
    revision: int | None = None,
):
    release_export, busy = acquire_export_permit(request)
    if busy is not None:
        return busy
    export_format = format.strip().casefold()
    session_id = session_id_from(request)
    engine = _engine(request)
    output = None
    try:
        if export_format == "bundle":
            engine.get_session(conversion_id, session_id=session_id)
            output = artifact_file_for_app(request.app.state.host_app)
        artifact = engine.export(
            conversion_id, expected_revision=revision, export_format=export_format,
            session_id=session_id, output=output,
        )
        output = None
        return stream_artifact_response(request, artifact, on_close=release_export)
    except Exception as exc:
        if output is not None:
            output.close()
        release_export()
        return _conv_error(exc)


@router.delete("/api/conversion/{conversion_id}")
async def conversion_delete(request: Request, conversion_id: str):
    deleted = _engine(request).delete(conversion_id, session_id=session_id_from(request))
    if not deleted:
        return error_json(404, "Conversion session not found")
    return {"success": True, "deleted": True}
