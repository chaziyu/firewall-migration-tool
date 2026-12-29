from __future__ import annotations

from ..common.base import FGScopedSourceModel


class FGFortiToken(FGScopedSourceModel):
    serial_number: str
    vdom: str | None = "root"
    status: str | None = None
    comments: str | None = None
    license: str | None = None
    os_ver: str | None = None
    reg_id: str | None = None
    activation_expire: int | None = None
    seed_configured: bool = False
    activation_code_configured: bool = False
