"""FastAPI router for Domain 3: FortiGate Portable CLI generation."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Request
from pydantic import BaseModel, ConfigDict

from fwmigrate.application.portable_cli import PortableCliService
from fwmigrate.web_asgi import dependencies_from
from fwmigrate.web_support.asgi_transport import read_source_upload_or_mount
from fwmigrate.web_support.reporting import _parse_bool

router = APIRouter()


def _parse_str_list(raw: object) -> list[str] | None:
    if raw is None:
        return None
    if isinstance(raw, str):
        stripped = raw.strip()
        if not stripped:
            return None
        try:
            parsed = json.loads(stripped)
            if isinstance(parsed, list):
                return [str(x).strip() for x in parsed if str(x).strip()]
        except json.JSONDecodeError:
            pass
        return [part.strip() for part in stripped.split(",") if part.strip()]
    if isinstance(raw, (list, tuple)):
        return [str(x).strip() for x in raw if str(x).strip()]
    raise ValueError("Expected a list of names")


def _parse_interface_map(raw: object) -> dict[str, str]:
    if raw is None:
        return {}
    if isinstance(raw, str):
        stripped = raw.strip()
        if not stripped:
            return {}
        try:
            raw = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValueError("interface_map must be valid JSON object") from exc
    if not isinstance(raw, dict):
        raise ValueError("interface_map must be an object mapping source to target interface")
    return {str(k).strip(): str(v).strip() for k, v in raw.items() if str(k).strip() and str(v).strip()}


class PortableCliRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")
    source_vendor: str = "fortigate"
    source: dict[str, Any] | None = None
    source_digest: str | None = None
    source_name: str | None = None
    categories: Any = None
    secret_mode: str = "comment_todo"
    vdoms: Any = None
    strip_vdom_wrapper: bool = False
    interface_map: Any = None


@router.post("/api/fortigate/portable-cli")
async def fortigate_portable_cli(request: Request):
    deps = dependencies_from(request)
    svc = PortableCliService(deps)
    uploaded = await read_source_upload_or_mount(request, max_bytes=int(deps.max_source_bytes))
    if uploaded is not None:
        raw_bytes, filename, form = uploaded
        return svc.generate(
            raw_bytes=raw_bytes,
            filename=filename,
            source_vendor=str(form.get("source_vendor") or form.get("vendor") or "fortigate"),
            categories=_parse_str_list(form.get("categories")),
            secret_mode=str(form.get("secret_mode") or "comment_todo").strip(),
            vdoms=_parse_str_list(form.get("vdoms")),
            strip_vdom_wrapper=_parse_bool(form.get("strip_vdom_wrapper")),
            interface_map=_parse_interface_map(form.get("interface_map")),
        )
    try:
        raw_json = await request.json()
    except Exception:
        raise ValueError("Upload a FortiGate configuration file or send a JSON request.")
    if not isinstance(raw_json, dict):
        raise ValueError("Upload a FortiGate configuration file or send a JSON request.")
    try:
        data = PortableCliRequest.model_validate(raw_json)
    except Exception:
        raise ValueError("Invalid request")
    return svc.generate(
        source_vendor=data.source_vendor or "fortigate",
        source=data.source,
        source_digest=data.source_digest,
        source_name=data.source_name,
        categories=_parse_str_list(data.categories),
        secret_mode=str(data.secret_mode or "comment_todo").strip(),
        vdoms=_parse_str_list(data.vdoms),
        strip_vdom_wrapper=bool(data.strip_vdom_wrapper),
        interface_map=_parse_interface_map(data.interface_map),
    )
