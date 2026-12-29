from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGHAMgmtInterface(FGScopedSourceModel):
    id: int | None = None
    interface: str | None = None
    gateway: str | None = None
    gateway6: str | None = None
    dst: str | None = None


class FGHASettings(FGScopedSourceModel):
    vdom: str | None = "root"
    mode: str | None = None
    group_id: int | None = None
    group_name: str | None = None
    priority: int | None = None
    hbdev: str | None = None
    session_pickup: str | None = None
    session_pickup_connectionless: str | None = None
    session_pickup_expectation: str | None = None
    session_pickup_nat: str | None = None
    session_pickup_delay: str | None = None
    override: str | None = None
    override_wait_time: str | None = None
    schedule: str | None = None
    load_balance_all: str | None = None
    monitor: list[str] = Field(default_factory=list)
    pingserver_monitor_interface: list[str] = Field(default_factory=list)
    secondary_vcluster: list[str] = Field(default_factory=list)
    ha_mgmt_status: str | None = None
    ha_mgmt_interfaces: list[FGHAMgmtInterface] = Field(default_factory=list)
    ha_direct: str | None = None
    unicast_hb: str | None = None
    unicast_hb_peerip: str | None = None
    unicast_hb_netmask: str | None = None
    encryption: str | None = None
    authentication: str | None = None
    password_configured: bool = False
    hb_interval: int | None = None
    hb_lost_threshold: int | None = None
    hello_holddown: int | None = None
    arps: int | None = None
    arps_interval: int | None = None
    sync_packet_balance: int | None = None
    weight: int | None = None
    cpu_threshold: int | None = None
    memory_threshold: int | None = None
    route_ttl: str | None = None
    route_wait: str | None = None
    route_hold: str | None = None
    multicast_ttl: str | None = None
    link_failed_signal: str | None = None
    standalone_mgmt_vdom: str | None = None
    standalone_config_sync: str | None = None
