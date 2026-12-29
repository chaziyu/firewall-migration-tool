from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGNTPServerEntry(FGScopedSourceModel):
    id: int | None = None
    server: str | None = None
    ntpv3: str | None = None
    authentication: str | None = None
    key_id: int | None = None
    key_configured: bool = False
    interface: str | None = None
    interface_select_method: str | None = None
    ip_type: str | None = None


class FGNTPSettings(FGScopedSourceModel):
    vdom: str | None = "root"
    ntpsync: str | None = None
    type: str | None = None
    syncinterval: int | None = None
    server_mode: str | None = None
    source_ip: str | None = None
    source_ip6: str | None = None
    authentication: str | None = None
    key_configured: bool = False
    interface: list[str] = Field(default_factory=list)
    ntpservers: list[FGNTPServerEntry] = Field(default_factory=list)
