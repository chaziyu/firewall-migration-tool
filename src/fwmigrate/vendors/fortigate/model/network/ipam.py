from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGIPAMExclusion(FGScopedSourceModel):
    id: int | None = None
    exclude_subnet: str | None = None


class FGIPAMRule(FGScopedSourceModel):
    name: str
    device: list[str] = Field(default_factory=list)
    interface: list[str] = Field(default_factory=list)
    role: str | None = None
    dhcp: str | None = None
    pool: str | None = None
    description: str | None = None


class FGIPAMPool(FGScopedSourceModel):
    name: str
    subnet: str | None = None
    description: str | None = None
    exclusions: list[FGIPAMExclusion] = Field(default_factory=list)


class FGSystemIPAM(FGScopedSourceModel):
    vdom: str | None = "root"
    status: str | None = None
    server_type: str | None = None
    pool_subnet: str | None = None
    manage_lan_addresses: str | None = None
    manage_lan_extension_addresses: str | None = None
    manage_ssid_addresses: str | None = None
    pools: list[FGIPAMPool] = Field(default_factory=list)
    rules: list[FGIPAMRule] = Field(default_factory=list)
