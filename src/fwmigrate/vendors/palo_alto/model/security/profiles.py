from __future__ import annotations

from typing import Any

from ..common.base import PANNamedSourceModel, PANNestedSourceModel


class PANBlockIPAction(PANNestedSourceModel):
    track_by: str | None = None
    duration: str | None = None


class PANVulnerabilityRule(PANNestedSourceModel):
    name: str | None = None
    threat_name: str | None = None
    host: str | None = None
    vendor_ids: list[str] | None = None
    cves: list[str] | None = None
    severities: list[str] | None = None
    category: str | None = None
    action: str | None = None
    block_ip: PANBlockIPAction | None = None
    packet_capture: str | None = None


class PANVulnerabilityException(PANNestedSourceModel):
    name: str | None = None
    action: str | None = None
    block_ip: PANBlockIPAction | None = None
    packet_capture: str | None = None
    time_interval: str | None = None
    time_threshold: str | None = None
    time_track_by: str | None = None
    exempt_ips: list[str] | None = None


class PANVulnerabilityProfile(PANNamedSourceModel):
    rules: list[PANVulnerabilityRule] | None = None
    exceptions: list[PANVulnerabilityException] | None = None
    inline_models: list[dict] | None = None


class PANSecurityProfileGroup(PANNamedSourceModel):
    antivirus: list[str] | None = None
    anti_spyware: list[str] | None = None
    vulnerability: list[str] | None = None
    url_filtering: list[str] | None = None
    file_blocking: list[str] | None = None
    wildfire_analysis: list[str] | None = None
    data_filtering: list[str] | None = None
    gtp: list[str] | None = None
    sctp: list[str] | None = None
    ai_security: list[str] | None = None
    disable_override: str | None = None


class PANAntivirusProfile(PANNamedSourceModel):
    description: str | None = None
    packet_capture: str | None = None
    decoders: list[dict[str, Any]] | None = None
    applications: list[dict[str, Any]] | None = None
    threat_exceptions: list[dict[str, Any]] | None = None
    inline_file_models: list[dict[str, Any]] | None = None
    wildfire_hold_mode: str | None = None


class PANDNSSecurityCategory(PANNestedSourceModel):
    name: str | None = None
    action: str | None = None
    log_level: str | None = None
    packet_capture: str | None = None


class PANDNSSignatureList(PANNestedSourceModel):
    name: str | None = None
    action: str | None = None
    packet_capture: str | None = None


class PANDNSException(PANNestedSourceModel):
    name: str | None = None


class PANDNSSinkhole(PANNestedSourceModel):
    ipv4_address: str | None = None
    ipv6_address: str | None = None


class PANInlineCloudModel(PANNestedSourceModel):
    name: str | None = None
    inline_policy_action: str | None = None
    local_deep_learning: str | None = None


class PANSpywareExemptIP(PANDNSException):
    source_index: int | None = None


class PANSpywareSignatureException(PANNestedSourceModel):
    name: str | None = None
    action: str | None = None
    action_settings: dict[str, Any] | None = None
    packet_capture: str | None = None
    exempt_ips: list[PANSpywareExemptIP] | None = None
    exempt_ip_members: list[str] | None = None


class PANAntiSpywareProfile(PANNamedSourceModel):
    description: str | None = None
    cloud_inline_analysis: str | None = None
    botnet_domains: dict[str, Any] | None = None
    inline_cloud_models: list[PANInlineCloudModel] | None = None
    signature_exceptions: list[PANSpywareSignatureException] | None = None
    dns_signature_lists: list[PANDNSSignatureList] | None = None
    dns_allow_list: list[PANDNSException] | None = None
    dns_threat_exceptions: list[PANDNSException] | None = None
    dns_sinkhole: PANDNSSinkhole | None = None
    dns_security_categories: list[PANDNSSecurityCategory] | None = None
    advanced_dns_security_categories: list[PANDNSSecurityCategory] | None = None
    rules: list[dict[str, Any]] | None = None
    threat_exceptions: list[dict[str, Any]] | None = None


class PANURLFilteringProfile(PANNamedSourceModel):
    description: str | None = None
    allow: list[str] | None = None
    alert: list[str] | None = None
    block: list[str] | None = None
    continue_categories: list[str] | None = None
    override_categories: list[str] | None = None
    credential_enforcement: dict[str, Any] | None = None
    log_http_hdr_xff: str | None = None
    log_http_hdr_user_agent: str | None = None
    log_http_hdr_referer: str | None = None
    safe_search_enforcement: str | None = None
    local_inline_cat: str | None = None
    cloud_inline_cat: str | None = None


class PANFileBlockingProfile(PANNamedSourceModel):
    description: str | None = None
    rules: list[dict[str, Any]] | None = None


class PANWildFireProfile(PANNamedSourceModel):
    description: str | None = None
    rules: list[dict[str, Any]] | None = None


class PANDataFilteringProfile(PANNamedSourceModel):
    description: str | None = None
    data_capture: str | None = None
    rules: list[dict[str, Any]] | None = None


class PANDoSProtectionProfile(PANNamedSourceModel):
    description: str | None = None
    type: str | None = None
    flood: dict[str, Any] | None = None
    resource: dict[str, Any] | None = None


class PANDecryptionProfile(PANNamedSourceModel):
    ssl_forward_proxy: dict[str, Any] | None = None
    ssl_inbound_proxy: dict[str, Any] | None = None
    ssl_no_proxy: dict[str, Any] | None = None
    ssl_protocol_settings: dict[str, Any] | None = None
    ssh_proxy: dict[str, Any] | None = None


class PANSSLDecryptSetting(PANNamedSourceModel):
    forward_trust_certificate: dict[str, Any] | None = None
    forward_untrust_certificate: dict[str, Any] | None = None
    trusted_root_ca: list[str] | None = None
    ssl_exclude_cert: list[dict[str, Any]] | None = None
