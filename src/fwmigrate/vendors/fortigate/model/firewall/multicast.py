from __future__ import annotations

from ..common.base import FGScopedSourceModel


class FGMulticastPolicy(FGScopedSourceModel):
    policy_id: int | None = None
    vdom: str | None = "root"
    uuid: str | None = None
    srcintf: list[str] | None = None
    dstintf: list[str] | None = None
    srcaddr: list[str] | None = None
    dstaddr: list[str] | None = None
    action: str | None = None
