from __future__ import annotations

from ..common.base import FGScopedSourceModel


class FGSystemStorage(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    status: str | None = None
    media_status: str | None = None
    order: int | None = None
    partition: str | None = None
    device: str | None = None
    size: int | None = None
    usage: str | None = None
    wanopt_mode: str | None = None
