"""FastAPI router for POST /api/source/sanitize (reuses SanitizerService and WORKERFS)."""

from __future__ import annotations

import os
from typing import Any

from fastapi import APIRouter, Request
from pydantic import BaseModel, ConfigDict

from fwmigrate.application.sanitizer import SanitizerService
from fwmigrate.web_api.sanitizer import _parse_keywords
from fwmigrate.web_asgi import dependencies_from, session_id_from
from fwmigrate.web_support.file_source import read_bounded
from fwmigrate.web_support.reporting import SourceSizeError, _parse_bool

router = APIRouter()


class SanitizeRequest(BaseModel):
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


@router.post("/api/source/sanitize")
async def source_sanitize(request: Request, data: SanitizeRequest | None = None) -> dict[str, Any]:
    deps = dependencies_from(request)
    svc = SanitizerService(deps)
    mounted = request.scope.get("fwmigrate.browser_mount")
    if mounted:
        limit = int(deps.max_source_bytes)
        if os.stat(mounted).st_size > limit:
            raise SourceSizeError("Source configuration exceeds the size limit.")
        form = request.scope.get("fwmigrate.browser_form") or {}
        mask_raw = form.get("mask_comments")
        with open(mounted, "rb") as stream:
            raw_bytes = read_bounded(stream, max_bytes=limit)
        return svc.sanitize(
            raw_bytes=raw_bytes,
            filename=str(form.get("filename") or "configuration"),
            source_vendor=str(form.get("source_vendor") or form.get("vendor") or ""),
            mode=str(form.get("mode") or "secrets_only").strip(),
            shift_private_ips=_parse_bool(form.get("shift_private_ips")),
            mask_comments=True if mask_raw is None else _parse_bool(mask_raw),
            custom_keywords=_parse_keywords(form.get("custom_keywords")),
        )
    if data is None:
        raise ValueError("Upload a configuration file or send a JSON sanitization request.")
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
