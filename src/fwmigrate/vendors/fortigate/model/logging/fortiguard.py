from __future__ import annotations

from ..common.base import FGScopedSourceModel


class FGLogFortiGuardSettings(FGScopedSourceModel):
    vdom: str | None = "root"
    status: str | None = None
    upload_option: str | None = None
    upload_interval: str | None = None
    upload_day: str | None = None
    upload_time: str | None = None
    enc_algorithm: str | None = None
    interface: str | None = None
    interface_select_method: str | None = None
