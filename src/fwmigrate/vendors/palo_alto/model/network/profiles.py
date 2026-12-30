from __future__ import annotations

from typing import Any

from ..common.base import PANNamedSourceModel


class PANGRETunnel(PANNamedSourceModel):
    tunnel_interface: str | None = None
    local_address: dict[str, Any] | None = None
    peer_address: dict[str, Any] | None = None
    ttl: str | None = None
    copy_tos: str | None = None
    keep_alive: dict[str, Any] | None = None
    disabled: str | None = None


class PANDNSProxy(PANNamedSourceModel):
    interfaces: list[str] | None = None
    default_primary: str | None = None
    default_secondary: str | None = None
    cache: dict[str, Any] | None = None
    tcp_queries: dict[str, Any] | None = None
    domain_servers: list[dict[str, Any]] | None = None


class PANMonitorProfile(PANNamedSourceModel):
    interval: str | None = None
    threshold: str | None = None
    action: str | None = None


class PANLLDPProfile(PANNamedSourceModel):
    mode: str | None = None
    snmp_syslog_notification: str | None = None
    option_tlvs: dict[str, Any] | None = None


class PANBFDProfile(PANNamedSourceModel):
    mode: str | None = None
    min_tx_interval: str | None = None
    min_rx_interval: str | None = None
    multiplier: str | None = None
    detection_mode: str | None = None
    hold_time: str | None = None
