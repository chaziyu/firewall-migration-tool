from __future__ import annotations

from ..common.base import FGScopedSourceModel


class FGRouterSettings(FGScopedSourceModel):
    vdom: str | None = "root"
    hostname: str | None = None
    show_filter: str | None = None
