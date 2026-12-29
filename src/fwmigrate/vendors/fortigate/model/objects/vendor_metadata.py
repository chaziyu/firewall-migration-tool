from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGFirewallRegion(FGScopedSourceModel):
    id: int | None = None
    name: str | None = None
    city: list[int] = Field(default_factory=list)


class FGVendorMAC(FGScopedSourceModel):
    id: int | None = None
    name: str | None = None
    mac_number: int | None = None
    obsolete: int | None = None
