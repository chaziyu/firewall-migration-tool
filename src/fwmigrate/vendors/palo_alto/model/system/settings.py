from __future__ import annotations

from typing import Any

from pydantic import Field

from ..common.base import PANNamedSourceModel, PANNestedSourceModel


class PANManagementServiceRoute(PANNestedSourceModel):
    name: str | None = None
    settings: dict[str, Any] = Field(default_factory=dict)


class PANSystemSettings(PANNamedSourceModel):
    hostname: str | None = None
    ip_address: str | None = None
    netmask: str | None = None
    default_gateway: str | None = None
    ipv6_address: str | None = None
    ipv6_default_gateway: str | None = None
    ipv6_link_local_address: str | None = None
    speed_duplex: str | None = None
    timezone: str | None = None
    domain: str | None = None
    update_server: str | None = None
    advanced_routing: str | None = None
    login_banner: str | None = None
    type: str | None = None
    dns_setting: dict[str, Any] | None = None
    ntp_servers: dict[str, Any] | None = None
    service: dict[str, Any] | None = None
    route: dict[str, Any] | None = None
    service_routes: list[PANManagementServiceRoute] | None = None
    panorama: dict[str, Any] | None = None
    snmp_setting: dict[str, Any] | None = None
    ssh: dict[str, Any] | None = None
    update_schedule: dict[str, Any] | None = None
    permitted_ip: list[str] | None = None


class PANHAConfig(PANNamedSourceModel):
    enabled: str | None = None
    mode: dict[str, Any] | None = None
    group: dict[str, Any] | None = None
    interface: dict[str, Any] | None = None
    election_option: dict[str, Any] | None = None
    state_synchronization: dict[str, Any] | None = None
    monitoring: dict[str, Any] | None = None


class PANDeviceSetupSetting(PANNamedSourceModel):
    config: dict[str, Any] | None = None
    management: dict[str, Any] | None = None
    wildfire: dict[str, Any] | None = None
    tcp: dict[str, Any] | None = None
    session: dict[str, Any] | None = None
    logging: dict[str, Any] | None = None
    ctd: dict[str, Any] | None = None
    application: dict[str, Any] | None = None
    alarm: dict[str, Any] | None = None
    user_id_collector: dict[str, Any] | None = None
    advanced_routing: dict[str, Any] | None = None
    rematch_sessions: str | None = None
    gtp: str | None = None
    sctp: str | None = None


class PANSCPServerProfile(PANNamedSourceModel):
    hostname: str | None = None
    port: str | None = None
    username: str | None = None
    password_configured: bool | None = None
    protocol: str | None = None
    servers: list[dict[str, Any]] | None = None


class PANSSHServerProfile(PANNamedSourceModel):
    hostname: str | None = None
    port: str | None = None
    username: str | None = None
    password_configured: bool | None = None
    protocol: str | None = None
    servers: list[dict[str, Any]] | None = None
