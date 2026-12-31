"""FastAPI router for safe Desktop update shutdown coordination."""

from __future__ import annotations

from fastapi import APIRouter, Request

from fwmigrate.web_support.asgi_transport import error_json
from fwmigrate.web_support.request_controls import is_live_access_allowed

router = APIRouter()


def _allowed(request: Request) -> bool:
    remote_addr = request.client.host if request.client else None
    host_header = request.headers.get("host") or request.url.netloc
    return is_live_access_allowed(
        request.app.state.config,
        remote_addr=remote_addr,
        host_url=f"{request.url.scheme}://{host_header}/",
    )


@router.post("/api/update/prepare-shutdown")
async def prepare_update_shutdown(request: Request):
    if not _allowed(request):
        return error_json(403, "Update shutdown is only allowed from local loopback sessions.")
    gate = request.app.state.controls["shutdown_gate"]
    if not gate.begin_shutdown(timeout=120.0):
        return error_json(
            409,
            "Active application tasks did not finish before the update timeout.",
            error_code="active_tasks_timeout",
        )
    return {"success": True, "drained": True}


@router.post("/api/update/cancel-shutdown")
async def cancel_update_shutdown(request: Request):
    if not _allowed(request):
        return error_json(403, "Update shutdown is only allowed from local loopback sessions.")
    request.app.state.controls["shutdown_gate"].resume()
    return {"success": True}
