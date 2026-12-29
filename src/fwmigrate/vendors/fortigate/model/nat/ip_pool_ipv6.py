from __future__ import annotations

from typing import Literal

from ..common.base import FGScopedSourceModel


class FGIPv6Pool(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    address_family: Literal["ipv6"] = "ipv6"
    add_nat46_route: str | None = None
    comments: str | None = None
    endip: str | None = None
    nat46: str | None = None
    startip: str | None = None
