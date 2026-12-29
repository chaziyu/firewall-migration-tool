from __future__ import annotations

from ..common.base import FGScopedSourceModel


class FGFortiExtender(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    id: int | None = None
    sn: str | None = None
    authorized: str | None = None
    admin: str | None = None
    ext_name: str | None = None
    description: str | None = None
    role: str | None = None
    mode: str | None = None
    wan_extension: str | None = None
    lan_extension: str | None = None
    device_id: str | None = None
    extension_type: str | None = None
    profile: str | None = None
    quota_limit: int | None = None
    billing_start_day: int | None = None
    override_allowaccess: str | None = None
    login_password_change: str | None = None
    login_password_configured: bool = False
