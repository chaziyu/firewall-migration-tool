"""FastAPI router for POST /api/source/sanitize (reuses SanitizerService and WORKERFS)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from pydantic import BaseModel, ConfigDict

from fwmigrate.application.sanitizer import SanitizerService
from fwmigrate.web_asgi import dependencies_from, session_id_from
from fwmigrate.web_support.asgi_transport import read_source_upload_or_mount
from fwmigrate.web_support.reporting import _parse_bool

router = APIRouter()


def _parse_keywords(raw: object) -> tuple[str, ...]:
    if isinstance(raw, (list, tuple)):
        return tuple(str(item).strip() for item in raw if str(item).strip())
    if isinstance(raw, str):
        return tuple(part.strip() for part in raw.split(",") if part.strip())
    return ()


class SanitizeRequest(BaseModel):
    """JSON body contract for POST /api/source/sanitize."""

    model_config = ConfigDict(extra="ignore")
    source_vendor: str | None = None
    source: dict[str, Any] | None = None
    source_digest: str | None = None
    source_name: str | None = None
    mode: str = "secrets_only"
    shift_private_ips: bool = False
    mask_comments: bool = True
    custom_keywords: Any = None


@router.post("/api/source/sanitize")
async def source_sanitize(request: Request) -> dict[str, Any]:
    deps = dependencies_from(request)
    svc = SanitizerService(deps)
    uploaded = await read_source_upload_or_mount(request, max_bytes=int(deps.max_source_bytes))
    if uploaded is not None:
        raw_bytes, filename, form = uploaded
        mask_raw = form.get("mask_comments")
        return svc.sanitize(
            raw_bytes=raw_bytes,
            filename=filename,
            source_vendor=str(form.get("source_vendor") or form.get("vendor") or ""),
            mode=str(form.get("mode") or "secrets_only").strip(),
            shift_private_ips=_parse_bool(form.get("shift_private_ips")),
            mask_comments=True if mask_raw is None else _parse_bool(mask_raw),
            custom_keywords=_parse_keywords(form.get("custom_keywords")),
        )
    try:
        raw_json = await request.json()
    except Exception:
        raise ValueError("Upload a configuration file or send a JSON sanitization request.")
    if not isinstance(raw_json, dict):
        raise ValueError("Upload a configuration file or send a JSON sanitization request.")
    try:
        data = SanitizeRequest.model_validate(raw_json)
    except Exception:
        raise ValueError("Invalid request")
    return svc.sanitize(
        source_vendor=data.source_vendor,
        source=data.source,
        source_digest=data.source_digest,
        source_name=data.source_name,
        session_id=session_id_from(request),
        mode=str(data.mode or "secrets_only").strip(),
        shift_private_ips=bool(data.shift_private_ips),
        mask_comments=bool(data.mask_comments),
        custom_keywords=_parse_keywords(data.custom_keywords),
    )
