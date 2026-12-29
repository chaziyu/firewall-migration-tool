from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGInternetServiceName(FGScopedSourceModel):
    name: str
    internet_service_id: int | None = None
    vdom: str | None = "root"


class FGInternetServiceCustomPortRange(FGScopedSourceModel):
    id: int | None = None
    start_port: int | None = None
    end_port: int | None = None


class FGInternetServiceCustomEntry(FGScopedSourceModel):
    id: int | None = None
    addr_mode: str | None = None
    protocol: int | None = None
    dst: list[str] = Field(default_factory=list)
    dst6: list[str] = Field(default_factory=list)
    port_ranges: list[FGInternetServiceCustomPortRange] = Field(default_factory=list)


class FGInternetServiceCustom(FGScopedSourceModel):
    name: str
    id: int | None = None
    comment: str | None = None
    reputation: int | None = None
    vdom: str | None = "root"
    entries: list[FGInternetServiceCustomEntry] = Field(default_factory=list)
