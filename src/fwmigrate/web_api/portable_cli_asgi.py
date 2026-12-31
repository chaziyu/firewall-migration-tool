"""FastAPI router for Domain 3: FortiGate Portable CLI generation."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from pydantic import BaseModel, ConfigDict

from fwmigrate.application.portable_cli import PortableCliService
from fwmigrate.web_api.portable_cli import _parse_interface_map, _parse_str_list
from fwmigrate.web_asgi import dependencies_from
from fwmigrate.web_support.asgi_transport import mounted_file_from, read_mounted_file
from fwmigrate.web_support.reporting import _parse_bool

router = APIRouter()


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
async def fortigate_portable_cli(request: Request, data: PortableCliRequest | None = None):
    deps = dependencies_from(request)
    svc = PortableCliService(deps)
    mount = mounted_file_from(request)
    if mount is not None:
        path, form = mount
        return svc.generate(
            raw_bytes=read_mounted_file(path, max_bytes=int(deps.max_source_bytes)),
            filename=str(form.get("filename") or "configuration"),
            source_vendor=str(form.get("source_vendor") or form.get("vendor") or "fortigate"),
            categories=_parse_str_list(form.get("categories")),
            secret_mode=str(form.get("secret_mode") or "comment_todo").strip(),
            vdoms=_parse_str_list(form.get("vdoms")),
            strip_vdom_wrapper=_parse_bool(form.get("strip_vdom_wrapper")),
            interface_map=_parse_interface_map(form.get("interface_map")),
        )
    if data is None:
        raise ValueError("Upload a FortiGate configuration file or send a JSON request.")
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
