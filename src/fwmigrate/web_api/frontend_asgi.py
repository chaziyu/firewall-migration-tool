"""FastAPI router serving built React frontend static assets."""

from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Request
from fastapi.responses import FileResponse

from fwmigrate.web_support.asgi_transport import error_json
from fwmigrate.web_support.static_cache import static_cache_control

router = APIRouter()


def _serve_file(base: Path, filename: str, *, use_cache_control: bool = True):
    root = base.resolve()
    target = (root / filename).resolve()
    if not target.is_relative_to(root) or not target.is_file():
        return error_json(404, "Not found")
    headers = {"Cache-Control": static_cache_control(filename)} if use_cache_control else None
    return FileResponse(target, headers=headers)


@router.get("/")
async def index(request: Request):
    dist = Path(request.app.state.config["FRONTEND_DIST_DIR"])
    target = dist / "index.html"
    if target.is_file():
        return FileResponse(target)
    return error_json(503, "Frontend build is unavailable")


@router.get("/assets/{filename:path}")
async def frontend_asset(request: Request, filename: str):
    return _serve_file(Path(request.app.state.config["FRONTEND_DIST_DIR"]) / "assets", filename)


@router.get("/fonts/{filename:path}")
async def frontend_font(request: Request, filename: str):
    return _serve_file(Path(request.app.state.config["FRONTEND_DIST_DIR"]) / "fonts", filename)


@router.get("/favicon.svg")
@router.get("/favicon.ico")
async def frontend_favicon(request: Request):
    return _serve_file(Path(request.app.state.config["FRONTEND_DIST_DIR"]), "favicon.svg", use_cache_control=False)


@router.get("/theme-init.js")
async def frontend_theme_init(request: Request):
    return _serve_file(Path(request.app.state.config["FRONTEND_DIST_DIR"]), "theme-init.js")
