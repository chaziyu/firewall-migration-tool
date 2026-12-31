"""FastAPI router for Domain 5: unified offline configuration conversion API."""

from __future__ import annotations

import threading
from typing import Any

from fastapi import APIRouter, Request
from pydantic import BaseModel, ConfigDict, Field

from fwmigrate.application.errors import NotFoundError, ValidationError
from fwmigrate.infrastructure.artifact_storage import artifact_file_for_app
from fwmigrate.web_api.source_asgi import _analyze
from fwmigrate.web_asgi import session_id_from
from fwmigrate.web_support.asgi_transport import (
    acquire_export_permit,
    error_json,
    json_fast_response,
    run_blocking,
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
    pair: str = Field(min_length=1)
    scope: str = "full"
    options: dict[str, Any] | None = None


class ConversionPatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    revision: int = Field(ge=1)
    scope: str | None = None
    options: dict[str, Any] | None = None


def _engine(request: Request):
    extensions = request.app.state.extensions
    engine = extensions.get("conversion_engine")
    if engine is not None:
        return engine
    with _ENGINE_LOCK:
        engine = extensions.get("conversion_engine")
        if engine is None:
            from fwmigrate.conversion.builtin import register_builtin_conversion_pairs
            from fwmigrate.conversion.cache import ConversionCache
            from fwmigrate.conversion.engine import ConversionEngine
            from fwmigrate.conversion.registry import conversion_pairs

            register_builtin_conversion_pairs()
            engine = ConversionEngine(registry=conversion_pairs, cache=ConversionCache())
            extensions["conversion_engine"] = engine
        return engine


def _resolve_entry(request: Request, payload: dict[str, Any], source_vendor: str):
    src = {k: payload[k] for k in ("source_digest", "source_name", "source") if payload.get(k) is not None}
    if payload.get("source_id") or payload.get("evidence_id"):
        src["evidence_id"] = payload.get("source_id") or payload.get("evidence_id")
    if not src.get("evidence_id") and not src.get("source_digest") and src.get("source") is None:
        raise ValidationError("A valid source_id or source payload is required")
    entry, _ = _analyze(request, src, source_vendor, use_cache=True)
    return entry


@router.get("/api/conversion/pairs")
async def conversion_list_pairs(request: Request, source_vendor: str | None = None):
    engine = _engine(request)
    return json_fast_response({"success": True, "pairs": engine.list_pairs(source_vendor=source_vendor)})


@router.post("/api/conversion")
async def conversion_start(request: Request, data: ConversionStartRequest):
    engine = _engine(request)
    try:
        reg = engine.registry.get_pair(data.pair)
    except KeyError as exc:
        raise NotFoundError(f"Conversion pair '{data.pair}' is not supported") from exc
    payload = data.model_dump()
    sid = session_id_from(request)

    def _exec():
        entry = _resolve_entry(request, payload, reg.source_vendor)
        return engine.convert(entry, pair_id=reg.pair_id, scope=data.scope, options=data.options, session_id=sid).to_response()

    return json_fast_response(await run_blocking(request, _exec), status_code=201)


@router.patch("/api/conversion/{conversion_id}")
async def conversion_patch(request: Request, conversion_id: str, data: ConversionPatchRequest):
    engine = _engine(request)
    sid = session_id_from(request)

    def _exec():
        existing = engine.get_session(conversion_id, session_id=sid)
        entry = _resolve_entry(request, {"evidence_id": existing.source_id, "source_digest": existing.source_digest}, existing.source_vendor)
        return engine.update(
            conversion_id, expected_revision=data.revision, entry=entry, scope=data.scope, options=data.options, session_id=sid,
        ).to_response()

    return json_fast_response(await run_blocking(request, _exec))


@router.get("/api/conversion/{conversion_id}/result")
async def conversion_result(request: Request, conversion_id: str):
    engine = _engine(request)
    return json_fast_response(engine.get_result(conversion_id, session_id=session_id_from(request)))


@router.get("/api/conversion/{conversion_id}/cli")
async def conversion_cli(request: Request, conversion_id: str, revision: int):
    engine = _engine(request)
    out = engine.get_output(conversion_id, expected_revision=revision, session_id=session_id_from(request))
    return json_fast_response({"conversion_id": out.conversion_id, "revision": out.revision, "commands": out.commands})


@router.get("/api/conversion/{conversion_id}/export")
async def conversion_export(
    request: Request, conversion_id: str, format: str = "commands", revision: int | None = None,
):
    engine = _engine(request)
    release_export, busy = acquire_export_permit(request)
    if busy is not None:
        return busy
    export_format = format.strip().casefold()
    sid = session_id_from(request)
    output = None
    try:
        def _build():
            nonlocal output
            if export_format == "bundle":
                engine.get_session(conversion_id, session_id=sid)
                output = artifact_file_for_app(request.app.state)
            artifact_local = engine.export(conversion_id, expected_revision=revision, export_format=export_format, session_id=sid, output=output)
            output = None
            return artifact_local

        artifact = await run_blocking(request, _build)
        return stream_artifact_response(request, artifact, on_close=release_export)
    except BaseException:
        if output is not None:
            output.close()
        release_export()
        raise


@router.delete("/api/conversion/{conversion_id}")
async def conversion_delete(request: Request, conversion_id: str):
    engine = _engine(request)
    if not engine.delete(conversion_id, session_id=session_id_from(request)):
        return error_json(404, "Conversion session not found")
    return {"success": True, "deleted": True}
