from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGNetflowCollector(FGScopedSourceModel):
    id: int | None = None
    collector_ip: str | None = None
    collector_port: int | None = None
    source_ip: str | None = None
    interface_select_method: str | None = None
    interface: str | None = None


class FGSystemNetflow(FGScopedSourceModel):
    vdom: str | None = "root"
    collectors: list[FGNetflowCollector] = Field(default_factory=list)
