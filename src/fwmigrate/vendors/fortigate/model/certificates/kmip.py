from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGKMIPServerEntry(FGScopedSourceModel):
    id: int | None = None
    cert: str | None = None
    port: int | None = None
    server: str | None = None
    status: str | None = None


class FGKMIPServer(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    interface: str | None = None
    interface_select_method: str | None = None
    password_configured: bool = False
    server_identity_check: str | None = None
    server_list: list[FGKMIPServerEntry] = Field(default_factory=list)
    source_ip: str | None = None
    ssl_min_proto_version: str | None = None
    username: str | None = None
