from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGOSPFArea(FGScopedSourceModel):
    id: str
    type: str | None = None
    default_cost: int | None = None
    authentication: str | None = None
    shortcut: str | None = None
    nssa_translator_role: str | None = None
    nssa_default_information_originate: str | None = None


class FGOSPFInterface(FGScopedSourceModel):
    name: str
    interface: str | None = None
    ip: str | None = None
    authentication: str | None = None
    network_type: str | None = None
    cost: int | None = None
    priority: int | None = None
    hello_interval: int | None = None
    dead_interval: int | None = None
    retransmit_interval: int | None = None
    transmit_delay: int | None = None
    mtu: int | None = None
    mtu_ignore: str | None = None
    bfd: str | None = None
    status: str | None = None
    auth_key_configured: bool = False


class FGOSPFNetwork(FGScopedSourceModel):
    id: int | None = None
    prefix: str | None = None
    area: str | None = None
    comments: str | None = None


class FGOSPFRedistribute(FGScopedSourceModel):
    name: str
    status: str | None = None
    metric: int | None = None
    metric_type: str | None = None
    tag: int | None = None
    routemap: str | None = None


class FGOSPFv3Settings(FGScopedSourceModel):
    vdom: str | None = "root"
    router_id: str | None = None
    default_information_originate: str | None = None
    default_information_metric: int | None = None
    default_information_metric_type: str | None = None
    default_information_route_map: str | None = None
    auto_cost_ref_bandwidth: int | None = None
    abr_type: str | None = None
    log_neighbour_changes: str | None = None
    bfd: str | None = None


class FGOSPFSettings(FGScopedSourceModel):
    vdom: str | None = "root"
    router_id: str | None = None
    default_information_originate: str | None = None
    default_information_metric: int | None = None
    default_information_metric_type: str | None = None
    default_information_route_map: str | None = None
    auto_cost_ref_bandwidth: int | None = None
    distance: int | None = None
    distance_external: int | None = None
    distance_inter_area: int | None = None
    distance_intra_area: int | None = None
    abr_type: str | None = None
    rfc1583_compatible: str | None = None
    log_neighbour_changes: str | None = None
    bfd: str | None = None
    restart_mode: str | None = None
    areas: list[FGOSPFArea] = Field(default_factory=list)
    ospf_interfaces: list[FGOSPFInterface] = Field(default_factory=list)
    networks: list[FGOSPFNetwork] = Field(default_factory=list)
    redistribute: list[FGOSPFRedistribute] = Field(default_factory=list)
