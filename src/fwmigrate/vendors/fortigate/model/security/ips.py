from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel
from ..firewall.dos import FGDoSAnomaly


class FGIPSDoSProfile(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    comments: str | None = None
    anomalies: list[FGDoSAnomaly] = Field(default_factory=list)


class FGIPSExemptIP(FGScopedSourceModel):
    id: int | None = None

    src_ip: str | None = None
    dst_ip: str | None = None


class FGIPSSettings(FGScopedSourceModel):
    vdom: str | None = "root"
    ips_packet_quota: int | None = None
    packet_log_history: int | None = None
    packet_log_memory: int | None = None
    packet_log_post_attack: int | None = None
    ha_session_pickup: str | None = None
    proxy_inline_ips: str | None = None


class FGIPSSensorEntry(FGScopedSourceModel):
    id: int | None = None

    # Signature selection / filtering
    rule: list[int] | None = Field(default_factory=list)
    cve: list[str] = Field(default_factory=list)

    application: str | None = None
    os: str | None = None
    protocol: str | None = None
    severity: str | None = None
    location: str | None = None

    vuln_type: list[int] | None = Field(default_factory=list)

    # Source/default matching
    default_action: str | None = None
    default_status: str | None = None

    # Configured/source action and status
    action: str | None = None
    status: str | None = None

    # Logging
    log: str | None = None
    log_packet: str | None = None
    log_attack_context: str | None = None

    # Quarantine / rate behavior
    quarantine: str | None = None
    quarantine_expiry: str | None = None
    quarantine_log: str | None = None

    rate_count: int | None = None
    rate_duration: int | None = None
    rate_mode: str | None = None
    rate_track: str | None = None

    # Source metadata / filtering
    last_modified: str | None = None

    # Nested exemptions
    exempt_ips: list[FGIPSExemptIP] = Field(default_factory=list)


class FGIPSSensor(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"

    # Main sensor settings
    comment: str | None = None
    block_malicious_url: str | None = None
    scan_botnet_connections: str | None = None

    # Logging / response
    extended_log: str | None = None
    replacemsg_group: str | None = None

    # Nested IPS filters / signatures
    entries: list[FGIPSSensorEntry] = Field(default_factory=list)
