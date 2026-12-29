from __future__ import annotations

from ..common.base import FGScopedSourceModel


class FGSDNProxy(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    password_configured: bool = False
    server: str | None = None
    server_port: int | None = None
    type: str | None = None
    username: str | None = None
