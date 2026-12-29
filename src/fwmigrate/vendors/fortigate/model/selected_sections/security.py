"""FortiGate selected section models (security)."""

from __future__ import annotations

from typing import Any, Literal

from ..base import FGScopedSourceModel
from pydantic import BaseModel, Field
from ..priority_sections import FGWebFilterWebSettings


class FGAntivirusSettings(FGScopedSourceModel):
    vdom: str | None = "root"
    machine_learning_detection: str | None = None
    grayware: str | None = None

class FGIPSSettings(FGScopedSourceModel):
    vdom: str | None = "root"
    ips_packet_quota: int | None = None
    packet_log_history: int | None = None
    packet_log_memory: int | None = None
    packet_log_post_attack: int | None = None
    ha_session_pickup: str | None = None
    proxy_inline_ips: str | None = None

class FGProxyPolicy(FGScopedSourceModel):
    policy_id: int | None = None
    vdom: str | None = "root"
    uuid: str | None = None
    name: str | None = None
    proxy: str | None = None
    status: str | None = None
    srcintf: list[str] = Field(default_factory=list)
    dstintf: list[str] = Field(default_factory=list)
    srcaddr: list[str] = Field(default_factory=list)
    dstaddr: list[str] = Field(default_factory=list)
    srcaddr6: list[str] = Field(default_factory=list)
    dstaddr6: list[str] = Field(default_factory=list)
    service: list[str] = Field(default_factory=list)
    action: str | None = None
    schedule: str | None = None
    logtraffic: str | None = None
    logtraffic_start: str | None = None
    comments: str | None = None
    groups: list[str] = Field(default_factory=list)
    users: list[str] = Field(default_factory=list)
    poolname: list[str] = Field(default_factory=list)
    utm_status: str | None = None
    profile_type: str | None = None
    profile_group: str | None = None
    profile_protocol_options: str | None = None
    av_profile: str | None = None
    webfilter_profile: str | None = None
    emailfilter_profile: str | None = None
    dlp_profile: str | None = None
    file_filter_profile: str | None = None
    ips_sensor: str | None = None
    application_list: str | None = None
    icap_profile: str | None = None
    cifs_profile: str | None = None
    waf_profile: str | None = None
    ssh_filter_profile: str | None = None
    ssl_ssh_profile: str | None = None
    replacemsg_override_group: str | None = None
    transparent: str | None = None
    webcache: str | None = None
    webcache_https: str | None = None
    http_tunnel_auth: str | None = None
    srcaddr_negate: str | None = None
    dstaddr_negate: str | None = None
    service_negate: str | None = None
    internet_service: str | None = None
    internet_service_name: list[str] = Field(default_factory=list)
    internet_service_group: list[str] = Field(default_factory=list)
    internet_service_custom: list[str] = Field(default_factory=list)
    access_proxy: list[str] = Field(default_factory=list)
    access_proxy6: list[str] = Field(default_factory=list)
    disclaimer: str | None = None
    redirect_url: str | None = None
    decryption_traffic_mirror: str | None = None

class FGAuthPolicy(FGScopedSourceModel):
    policy_id: int | None = None
    vdom: str | None = "root"
    name: str | None = None
    status: str | None = None
    srcintf: list[str] = Field(default_factory=list)
    srcaddr: list[str] = Field(default_factory=list)
    dstaddr: list[str] = Field(default_factory=list)
    srcaddr6: list[str] = Field(default_factory=list)
    dstaddr6: list[str] = Field(default_factory=list)
    service: str | None = None
    groups: list[str] = Field(default_factory=list)
    users: list[str] = Field(default_factory=list)
    active_auth_method: str | None = None
    sso_auth_method: str | None = None
    web_auth_cookie: str | None = None
    http_auth_type: str | None = None
    srcaddr_negate: str | None = None
    dstaddr_negate: str | None = None
    comments: str | None = None

class FGAVProtocolConfig(FGScopedSourceModel):
    protocol: str
    av_scan: str | None = None
    options: str | None = None
    archive_block: list[str] = Field(default_factory=list)
    archive_log: list[str] = Field(default_factory=list)
    outbreak_prevention: str | None = None
    quarantine: str | None = None
    emulator: str | None = None
    executables: str | None = None
    external_blocklist: str | None = None
    content_disarm: str | None = None

class FGAntivirusProfile(FGScopedSourceModel):
    external_blocklist_enable_all: str | None = None
    name: str
    vdom: str | None = "root"
    comment: str | None = None
    feature_set: str | None = None
    inspection_mode: str | None = None
    ftgd_analytics: str | None = None
    analytics_db: str | None = None
    mobile_malware_db: str | None = None
    av_virus_log: str | None = None
    av_block_log: str | None = None
    extended_log: str | None = None
    scan_mode: str | None = None
    replacemsg_group: str | None = None
    ems_threat_feed: str | None = None
    outbreak_prevention: str | None = None
    outbreak_prevention_archive_scan: str | None = None
    scan_botnet_connections: str | None = None
    protocols: list[FGAVProtocolConfig] = Field(default_factory=list)

class FGWebFilterFTGDFilter(FGScopedSourceModel):
    id: int | None = None
    category: int | None = None
    action: str | None = None
    log: str | None = None
    warning_prompt: str | None = None
    warn_duration: str | None = None
    auth_usr_grp: list[str] = Field(default_factory=list)
    override_replacemsg: str | None = None

class FGWebFilterFTGDSettings(FGScopedSourceModel):
    options: list[str] = Field(default_factory=list)
    overrides: list[str] = Field(default_factory=list)
    exempt_quota: str | None = None
    max_quota_timeout: int | None = None
    rate_crl_urls: int | None = None
    rate_css_urls: int | None = None
    rate_image_urls: int | None = None
    rate_javascript_urls: int | None = None

class FGWebFilterOverrideSettings(FGScopedSourceModel):
    ovrd_scope: str | None = None

class FGWebFilterProfile(FGScopedSourceModel):
    override_settings: FGWebFilterOverrideSettings | None = None
    name: str
    vdom: str | None = "root"
    comment: str | None = None
    feature_set: str | None = None
    inspection_mode: str | None = None
    options: list[str] = Field(default_factory=list)
    replacemsg_group: str | None = None
    ovrd_perm: str | None = None
    post_action: str | None = None
    log_all_url: str | None = None
    web_content_log: str | None = None
    web_url_log: str | None = None
    web_invalid_domain_log: str | None = None
    web_ftgd_err_log: str | None = None
    web_ftgd_quota_usage: str | None = None
    extended_log: str | None = None
    wisp: str | None = None
    wisp_algorithm: str | None = None
    https_replacemsg: str | None = None
    urlfilter_table: int | None = None
    block_invalid_url: str | None = None
    safe_search: list[str] = Field(default_factory=list)
    youtube_restrict: str | None = None
    ftgd_options: list[str] = Field(default_factory=list)
    ftgd_ovrd: list[str] = Field(default_factory=list)
    ftgd_wf: FGWebFilterFTGDSettings | None = None
    ftgd_filters: list[FGWebFilterFTGDFilter] = Field(default_factory=list)
    web_settings: "FGWebFilterWebSettings | None" = None

class FGURLFilterEntry(FGScopedSourceModel):
    id: int | None = None
    url: str | None = None
    type: str | None = None
    action: str | None = None
    status: str | None = None
    exempt: str | None = None
    web_proxy_profile: str | None = None
    referrer_host: str | None = None
    dns_address_family: str | None = None
    antiphish_action: str | None = None

class FGURLFilterTable(FGScopedSourceModel):
    id: int | None = None
    vdom: str | None = "root"
    name: str | None = None
    comment: str | None = None
    one_arm_ips_urlfilter: str | None = None
    ip_addr_block: str | None = None
    ip4_mapped_ip6: str | None = None
    entries: list[FGURLFilterEntry] = Field(default_factory=list)

class FGWebFilterLocalCategory(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    id: int | None = None
    status: str | None = None
    desc: str | None = None

class FGWebFilterLocalRating(FGScopedSourceModel):
    url: str
    vdom: str | None = "root"
    rating: list[int] = Field(default_factory=list)
    status: str | None = None
    comment: str | None = None

class FGWebFilterOverride(FGScopedSourceModel):
    id: int | None = None
    vdom: str | None = "root"
    status: str | None = None
    user: str | None = None
    user_group: str | None = None
    ip: str | None = None
    ip6: str | None = None
    new_profile: str | None = None
    old_profile: str | None = None
    scope: str | None = None
    expires: str | None = None
    initiator: str | None = None

class FGDNSFilterFTGDFilter(FGScopedSourceModel):
    id: int | None = None
    category: int | None = None
    action: str | None = None
    log: str | None = None

class FGDNSDomainSettings(FGScopedSourceModel):
    domain_filter_table: int | None = None

class FGDNSFortiGuardSettings(FGScopedSourceModel):
    options: list[str] | None = None

class FGDNSFilterProfile(FGScopedSourceModel):
    ftgd_dns: FGDNSFortiGuardSettings | None = None
    domain_filter: FGDNSDomainSettings | None = None
    name: str
    vdom: str | None = "root"
    comment: str | None = None
    block_action: str | None = None
    redirect_portal: str | None = None
    redirect_portal6: str | None = None
    block_botnet: str | None = None
    safe_search: str | None = None
    youtube_restrict: str | None = None
    log_all_domain: str | None = None
    sdns_ftgd_err_log: str | None = None
    sdns_domain_log: str | None = None
    strip_ech: str | None = None
    external_ip_blocklist: list[str] = Field(default_factory=list)
    transparent_dns_database: list[str] = Field(default_factory=list)
    domain_filter_table: int | None = None
    ftgd_options: list[str] = Field(default_factory=list)
    ftgd_filters: list[FGDNSFilterFTGDFilter] = Field(default_factory=list)

class FGDNSDomainFilterEntry(FGScopedSourceModel):
    id: int | None = None
    domain: str | None = None
    type: str | None = None
    action: str | None = None
    status: str | None = None

class FGDNSDomainFilterTable(FGScopedSourceModel):
    id: int | None = None
    vdom: str | None = "root"
    name: str | None = None
    comment: str | None = None
    entries: list[FGDNSDomainFilterEntry] = Field(default_factory=list)

class FGApplicationListEntry(FGScopedSourceModel):
    id: int | None = None
    category: list[int] = Field(default_factory=list)
    application: list[int] = Field(default_factory=list)
    risk: list[int] = Field(default_factory=list)
    popularity: list[int] = Field(default_factory=list)
    protocols: list[str] = Field(default_factory=list)
    vendor: list[str] = Field(default_factory=list)
    technology: list[str] = Field(default_factory=list)
    behavior: list[str] = Field(default_factory=list)
    action: str | None = None
    log: str | None = None
    log_packet: str | None = None
    per_ip_shaper: str | None = None
    session_ttl: str | None = None
    shaper: str | None = None
    shaper_reverse: str | None = None
    quarantine: str | None = None
    quarantine_expiry: str | None = None
    quarantine_log: str | None = None
    sub_category: str | None = None

class FGApplicationList(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    comment: str | None = None
    options: list[str] = Field(default_factory=list)
    other_application_action: str | None = None
    other_application_log: str | None = None
    unknown_application_action: str | None = None
    unknown_application_log: str | None = None
    enforce_default_app_port: str | None = None
    default_network_services: str | None = None
    deep_app_inspection: str | None = None
    extended_log: str | None = None
    replacemsg_group: str | None = None
    control_default_network_services: str | None = None
    entries: list[FGApplicationListEntry] = Field(default_factory=list)

class FGFileFilterRule(FGScopedSourceModel):
    name: str
    comment: str | None = None
    protocol: list[str] = Field(default_factory=list)
    file_type: list[str] = Field(default_factory=list)
    action: str | None = None
    direction: str | None = None
    password_protected: str | None = None

class FGFileFilterProfile(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    comment: str | None = None
    feature_set: str | None = None
    replacemsg_group: str | None = None
    log: str | None = None
    extended_log: str | None = None
    scan_archive_contents: str | None = None
    rules: list[FGFileFilterRule] = Field(default_factory=list)

class FGEmailFilterProfile(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    comment: str | None = None
    feature_set: str | None = None
    replacemsg_group: str | None = None
    spam_filtering: str | None = None
    options: list[str] = Field(default_factory=list)
    spam_log: str | None = None
    spam_log_fortiguard_response: str | None = None
    external: str | None = None
    spam_bword_table: int | None = None
    spam_bword_threshold: int | None = None
    spam_bwl_table: int | None = None
    spam_mheader_table: int | None = None
    spam_ipbwl_table: int | None = None
    spam_iptrust_table: int | None = None

class FGSIPSettings(FGScopedSourceModel):
    values: dict[str, Any] = Field(default_factory=dict)

class FGVoIPProfile(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    comment: str | None = None
    feature_set: str | None = None
    sip_status: str | None = None
    sip_rtp: str | None = None
    sip_strict_register: str | None = None
    sip_invite_rate: int | None = None
    sip_register_rate: int | None = None
    sip_log_violations: str | None = None
    sip: FGSIPSettings | None = None

class FGWAFChild(FGScopedSourceModel):
    source_path: str
    values: dict[str, Any] = Field(default_factory=dict)

class FGWAFProfile(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    comment: str | None = None
    extended_log: str | None = None
    external: str | None = None
    replacemsg_group: str | None = None
    children: list[FGWAFChild] = Field(default_factory=list)

class FGSSLSSHProtocolConfig(FGScopedSourceModel):
    protocol: str
    ports: list[int] = Field(default_factory=list)
    status: str | None = None
    client_certificate: str | None = None
    unsupported_ssl_cipher: str | None = None
    unsupported_ssl_negotiation: str | None = None
    unsupported_ssl_version: str | None = None
    expired_server_cert: str | None = None
    revoked_server_cert: str | None = None
    untrusted_server_cert: str | None = None
    cert_validation_timeout: str | None = None
    cert_validation_failure: str | None = None
    sni_server_cert_check: str | None = None
    min_allowed_ssl_version: str | None = None
    quic: str | None = None
    proxy_after_tcp_handshake: str | None = None

class FGSSLSSHProfile(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    comment: str | None = None
    caname: str | None = None
    untrusted_caname: list[str] = Field(default_factory=list)
    server_cert_mode: str | None = None
    server_cert: str | None = None
    use_ssl_server: str | None = None
    ssl_exemption_ip_rating: str | None = None
    ssl_exemption_log: str | None = None
    ssl_anomaly_log: str | None = None
    ssl_negotiation_log: str | None = None
    ssl_server_cert_log: str | None = None
    ssl_handshake_log: str | None = None
    rpc_over_http: str | None = None
    mapi_over_https: str | None = None
    supported_alpn: str | None = None
    ech_outer_sni: str | None = None
    protocols: list[FGSSLSSHProtocolConfig] = Field(default_factory=list)
    exemptions: list["FGSSLSSHExemption"] = Field(default_factory=list)

class FGSSLSSHExemption(FGScopedSourceModel):
    id: int | None = None
    type: str | None = None
    address: str | None = None
    address6: str | None = None
    wildcard_fqdn: str | None = None
    regex: str | None = None
    fortiguard_category: int | None = None
    status: str | None = None

class FGThreatWeightLevel(FGScopedSourceModel):
    low: int | None = None
    medium: int | None = None
    high: int | None = None
    critical: int | None = None

class FGThreatWeightIPS(FGScopedSourceModel):
    info_severity: str | None = None
    low_severity: str | None = None
    medium_severity: str | None = None
    high_severity: str | None = None
    critical_severity: str | None = None

class FGThreatWeightMalware(FGScopedSourceModel):
    virus_infected: str | None = None
    virus_file_type_executable: str | None = None
    virus_outbreak_prevention: str | None = None
    virus_scan_error: str | None = None
    botnet_connection: str | None = None
    command_blocked: str | None = None
    file_blocked: str | None = None
    oversize: str | None = None
    switch_proto: str | None = None
    mimefragmented: str | None = None
    content_disarm: str | None = None
    fortisandbox: str | None = None
    fortindr: str | None = None
    malware_list: str | None = None
    ems_threat_feed: str | None = None
    fsa_malicious: str | None = None
    fsa_high_risk: str | None = None
    fsa_medium_risk: str | None = None
    inline_block: str | None = None

class FGThreatWeightCategoryEntry(FGScopedSourceModel):
    id: int | None = None
    category: int | None = None
    level: str | None = None

class FGLogThreatWeight(FGScopedSourceModel):
    vdom: str | None = "root"
    status: str | None = None
    blocked_connection: str | None = None
    failed_connection: str | None = None
    url_block_detected: str | None = None
    url_block_detect: str | None = None
    botnet_connection_detected: str | None = None
    level: FGThreatWeightLevel | None = None
    ips: FGThreatWeightIPS | None = None
    malware: FGThreatWeightMalware | None = None
    web: list[FGThreatWeightCategoryEntry] = Field(default_factory=list)
    application: list[FGThreatWeightCategoryEntry] = Field(default_factory=list)

class FGLocalInPolicy(FGScopedSourceModel):
    policy_id: int | None = None
    vdom: str | None = "root"
    address_family: Literal["ipv4", "ipv6"] = "ipv4"
    uuid: str | None = None
    intf: list[str] = Field(default_factory=list)
    srcaddr: list[str] = Field(default_factory=list)
    dstaddr: list[str] = Field(default_factory=list)
    srcaddr_negate: str | None = None
    dstaddr_negate: str | None = None
    action: str | None = None
    service: list[str] = Field(default_factory=list)
    service_negate: str | None = None
    schedule: str | None = None
    status: str | None = None
    comments: str | None = None
    virtual_patch: str | None = None
