from __future__ import annotations

from ..common.base import FGScopedSourceModel


class FGTACACSServer(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    server: str | None = None
    secret_configured: bool = False
    secondary_server: str | None = None
    secondary_secret_configured: bool = False
    tertiary_server: str | None = None
    tertiary_secret_configured: bool = False
    port: int | None = None
    authen_type: str | None = None
    authorization: str | None = None
    source_ip: str | None = None
    interface: str | None = None
    interface_select_method: str | None = None
