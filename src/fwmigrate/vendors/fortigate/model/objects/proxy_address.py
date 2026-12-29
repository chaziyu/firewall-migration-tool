from __future__ import annotations

from ..common.base import FGScopedSourceModel


class FGProxyAddress(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    type: str | None = None
    host_regex: str | None = None
