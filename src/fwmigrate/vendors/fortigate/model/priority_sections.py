from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class FGSystemSettings(BaseModel):
    default_voip_alg_mode: str | None = None
    sip_nat_trace: str | None = None
    h323_direct_model: str | None = None
    vdom: str | None = "root"
    opmode: str | None = None
    ngfw_mode: str | None = None
    inspection_mode: str | None = None
    central_nat: str | None = None
    manageip: str | None = None
    manageip6: str | None = None
    ip: str | None = None
    ip6: str | None = None
    device: str | None = None
    gateway: str | None = None
    gateway6: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)
    unset_fields: set[str] = Field(default_factory=set)


class FGDHCPv6Range(BaseModel):
    id: int | None = None
    start_ip: str | None = None
    end_ip: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)


class FGDHCPv6PrefixRange(BaseModel):
    id: int | None = None
    start_prefix: str | None = None
    end_prefix: str | None = None
    prefix_length: int | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)


class FGDHCPv6Option(BaseModel):
    id: int | None = None
    code: int | None = None
    type: str | None = None
    ip6: str | None = None
    value: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)


class FGDHCPv6Server(BaseModel):
    id: int | None = None
    vdom: str | None = "root"
    interface: str | None = None
    status: str | None = None
    subnet: str | None = None
    ip_mode: str | None = None
    prefix_mode: str | None = None
    rapid_commit: str | None = None
    lease_time: int | None = None
    dns_service: str | None = None
    dns_search_list: str | None = None
    dns_server1: str | None = None
    dns_server2: str | None = None
    dns_server3: str | None = None
    dns_server4: str | None = None
    domain: str | None = None
    ip_ranges: list[FGDHCPv6Range] = Field(default_factory=list)
    prefix_ranges: list[FGDHCPv6PrefixRange] = Field(default_factory=list)
    options: list[FGDHCPv6Option] = Field(default_factory=list)
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)


class FGVirtualSwitchPort(BaseModel):
    name: str
    alias: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)


class FGVirtualSwitch(BaseModel):
    name: str
    vdom: str | None = None
    physical_switch: str | None = None
    vlan: int | None = None
    span: str | None = None
    span_dest_port: str | None = None
    span_direction: str | None = None
    span_source_port: str | None = None
    ports: list[FGVirtualSwitchPort] = Field(default_factory=list)
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)


class FGPhysicalSwitch(BaseModel):
    name: str
    vdom: str | None = None
    age_enable: str | None = None
    age_val: int | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)


class FGSystemIKE(BaseModel):
    dh_keypair_cache: str | None = None
    dh_keypair_count: int | None = None
    dh_keypair_throttle: str | None = None
    dh_mode: str | None = None
    dh_multiprocess: str | None = None
    dh_worker_count: int | None = None
    embryonic_limit: int | None = None
    dh_groups: list["FGSystemIKEDHGroup"] = Field(default_factory=list)
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)
    unset_fields: set[str] = Field(default_factory=set)


class FGSystemIKEDHGroup(BaseModel):
    group: str
    keypair_cache: str | None = None
    keypair_count: int | None = None
    mode: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)


class FGWebFilterWebSettings(BaseModel):
    vdom: str | None = "root"
    allowlist: list[str] = Field(default_factory=list)
    blocklist: str | None = None
    bword_table: int | None = None
    bword_threshold: int | None = None
    content_header_list: int | None = None
    keyword_match: list[str] = Field(default_factory=list)
    log_search: str | None = None
    safe_search: list[str] = Field(default_factory=list)
    urlfilter_table: int | None = None
    vimeo_restrict: str | None = None
    youtube_restrict: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)


class FGWebFilterSearchEngine(BaseModel):
    name: str
    vdom: str | None = "root"
    charset: str | None = None
    hostname: str | None = None
    query: str | None = None
    safesearch: str | None = None
    safesearch_str: str | None = None
    url: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)


class FGICAPHeader(BaseModel):
    id: int | None = None
    name: str | None = None
    content: str | None = None
    base64_encoding: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)


class FGICAPProfile(BaseModel):
    name: str
    vdom: str | None = "root"
    request: str | None = None
    response: str | None = None
    request_server: str | None = None
    response_server: str | None = None
    request_path: str | None = None
    response_path: str | None = None
    request_failure: str | None = None
    response_failure: str | None = None
    respmod_default_action: str | None = None
    streaming_content_bypass: str | None = None
    file_transfer: list[str] = Field(default_factory=list)
    file_transfer_server: str | None = None
    file_transfer_path: str | None = None
    methods: list[str] = Field(default_factory=list)
    timeout: int | None = None
    preview: str | None = None
    preview_data_length: int | None = None
    headers: list[FGICAPHeader] = Field(default_factory=list)
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)


class FGVirtualPatchProfile(BaseModel):
    name: str
    vdom: str | None = "root"
    comment: str | None = None
    severity: list[str] = Field(default_factory=list)
    action: str | None = None
    log: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)


class FGFCTEMSEntry(BaseModel):
    id: int | None = None
    name: str | None = None
    status: str | None = None
    server: str | None = None
    https_port: int | None = None
    source_ip: str | None = None
    interface: str | None = None
    interface_select_method: str | None = None
    capabilities: list[str] = Field(default_factory=list)
    pull_tags: str | None = None
    pull_vulnerabilities: str | None = None
    pull_malware_hash: str | None = None
    pull_sysinfo: str | None = None
    certificate: str | None = None
    verifying_ca: str | None = None
    tenant_id: str | None = None
    access_key_configured: bool = False
    # Structural evidence: distinguish truly empty slots from explicit commands or child blocks.
    source_has_content: bool = False
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)


class FGSSHSetting(BaseModel):
    vdom: str = "root"
    caname: str | None = None
    untrusted_caname: str | None = None
    host_trusted_checking: str | None = None
    hostkey_dsa1024: str | None = None
    hostkey_ecdsa256: str | None = None
    hostkey_ecdsa384: str | None = None
    hostkey_ecdsa521: str | None = None
    hostkey_ed25519: str | None = None
    hostkey_rsa2048: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)
    unset_fields: set[str] = Field(default_factory=set)


class FGSSHLocalCredential(BaseModel):
    name: str
    source: str | None = None
    private_key_configured: bool = False
    password_configured: bool = False
    public_key_configured: bool = False
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)
