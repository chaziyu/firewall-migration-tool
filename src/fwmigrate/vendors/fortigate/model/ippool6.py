from typing import Any, Literal

from .base import FGScopedSourceModel
from pydantic import BaseModel, Field


class FGIPPool6(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    address_family: Literal["ipv6"] = "ipv6"
    add_nat46_route: str | None = None
    comments: str | None = None
    endip: str | None = None
    nat46: str | None = None
    startip: str | None = None
