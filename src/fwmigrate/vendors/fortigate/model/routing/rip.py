from __future__ import annotations

from ..common.base import FGScopedSourceModel


class FGRIPSettings(FGScopedSourceModel):
    vdom: str | None = "root"
    version: str | None = None
    default_information_originate: str | None = None
    default_metric: int | None = None
    update_timer: int | None = None
    timeout_timer: int | None = None
    garbage_timer: int | None = None
    max_out_metric: int | None = None
    recv_buffer_size: str | None = None
