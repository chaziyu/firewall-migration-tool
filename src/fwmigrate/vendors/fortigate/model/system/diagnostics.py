from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGOnDemandSniffer(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    advanced_filter: str | None = None
    hosts: str | None = None
    interface: str | None = None
    max_packet_count: int | None = None
    non_ip_packet: str | None = None
    ports: list[int] = Field(default_factory=list)
    protocols: list[int] = Field(default_factory=list)


class FGAffinityInterrupt(FGScopedSourceModel):
    id: int | None = None
    affinity_cpumask: str | None = None
    default_affinity_cpumask: str | None = None
    interrupt: str | None = None


class FGSerialPort(FGScopedSourceModel):
    name: str
