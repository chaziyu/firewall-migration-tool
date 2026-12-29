from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGSNMPSysinfo(FGScopedSourceModel):
    vdom: str | None = "root"
    status: str | None = None
    description: str | None = None
    location: str | None = None
    contact_info: str | None = None
    engine_id: str | None = None
    trap_high_cpu_threshold: int | None = None
    trap_low_memory_threshold: int | None = None
    trap_log_full_threshold: int | None = None


class FGSNMPCommunityHost(FGScopedSourceModel):
    id: int | None = None
    ip: str | None = None
    source_ip: str | None = None
    ha_direct: str | None = None
    host_type: str | None = None
    interface: str | None = None
    interface_select_method: str | None = None


class FGSNMPUser(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    status: str | None = None
    security_level: str | None = None
    auth_proto: str | None = None
    auth_pwd_configured: bool = False
    priv_proto: str | None = None
    priv_pwd_configured: bool = False
    queries: str | None = None
    query_port: str | None = None
    notify_hosts: list[str] = Field(default_factory=list)
    notify_hosts6: list[str] = Field(default_factory=list)
    notify_port: int | None = None
    source_ip: str | None = None
    source_ipv6: str | None = None
    ha_direct: str | None = None
    events: list[str] = Field(default_factory=list)
    mib_view: str | None = None
    vdoms: str | None = None


class FGSNMPCommunity(FGScopedSourceModel):
    id: int | None = None
    vdom: str | None = "root"
    name: str | None = None
    community_configured: bool = False
    status: str | None = None
    query_v1_status: str | None = None
    query_v1_port: int | None = None
    query_v2c_status: str | None = None
    query_v2c_port: int | None = None
    trap_v1_status: str | None = None
    trap_v1_lport: int | None = None
    trap_v1_rport: int | None = None
    trap_v2c_status: str | None = None
    trap_v2c_lport: int | None = None
    trap_v2c_rport: int | None = None
    events: list[str] = Field(default_factory=list)
    mib_view: str | None = None
    vdoms: str | None = None
    hosts: list[FGSNMPCommunityHost] = Field(default_factory=list)
