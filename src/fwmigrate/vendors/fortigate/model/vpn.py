from typing import Any

from pydantic import BaseModel, Field


class FGIPsecPhase1(BaseModel):
    ip_version: str | None = None
    ppk: str | None = None
    auth: str | None = None
    add_route: str | None = None
    local_gw6: str | None = None
    remote_gw6: str | None = None
    passive_mode: str | None = None
    fragmentation: str | None = None
    auto_discovery_sender: str | None = None
    auto_discovery_receiver: str | None = None
    auto_discovery_forwarder: str | None = None
    network_overlay: str | None = None
    network_id: int | None = None
    rekey: str | None = None
    mode_cfg: str | None = None
    eap: str | None = None
    eap_identity: str | None = None
    xauthtype: str | None = None
    authusrgrp: str | None = None
    ipv4_start_ip: str | None = None
    ipv4_end_ip: str | None = None
    ipv4_split_include: str | None = None
    ipv4_split_exclude: str | None = None
    dns_mode: str | None = None
    npu_offload: str | None = None
    peertype: str | None = None
    net_device: str | None = None
    transport: str | None = None
    name: str
    vdom: str | None = "root"

    # Tunnel / gateway type
    type: str | None = None

    # Local attachment
    interface: str | None = None
    local_gw: str | None = None

    # Remote peer
    remote_gw: str | None = None
    remotegw_ddns: str | None = None

    # IKE
    ike_version: str | None = None
    mode: str | None = None
    authmethod: str | None = None
    authmethod_remote: str | None = None
    proposal: list[str] = Field(default_factory=list)
    dhgrp: list[int] | None = Field(default_factory=list)

    # Phase 1 lifetime
    keylife: int | None = None

    # NAT traversal / liveness
    nattraversal: str | None = None
    dpd: str | None = None
    dpd_retrycount: int | None = None
    dpd_retryinterval: str | None = None

    # Optional identity/certificate references
    localid: str | None = None
    localid_type: str | None = None
    peerid: str | None = None
    certificate: list[str] = Field(default_factory=list)

    # Credential presence metadata; the credential itself is never retained.
    psk_configured: bool | None = None
    ppk_secret_configured: bool | None = None
    auth_password_configured: bool | None = None
    group_authentication_secret_configured: bool | None = None

    # Metadata
    comments: str | None = None

    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)


class FGIPsecPhase2(BaseModel):
    keylife_type: str | None = None
    encapsulation: str | None = None
    add_route: str | None = None
    route_overlap: str | None = None
    auth: str | None = None
    keepalive: str | None = None
    name: str
    vdom: str | None = "root"

    # Link to Phase 1
    phase1name: str | None = None

    # Phase 2 crypto
    proposal: list[str] = Field(default_factory=list)
    pfs: str | None = None
    dhgrp: list[int] | None = Field(default_factory=list)

    # Lifetime
    keylifeseconds: int | None = None
    keylifekbs: int | None = None
    protocol: int | None = None
    src_port: int | None = None
    dst_port: int | None = None

    # Source selector
    src_addr_type: str | None = None
    src_subnet: str | None = None
    src_start_ip: str | None = None
    src_end_ip: str | None = None
    src_name: str | None = None
    src_subnet6: str | None = None
    src_start_ip6: str | None = None
    src_end_ip6: str | None = None
    src_name6: str | None = None

    # Destination selector
    dst_addr_type: str | None = None
    dst_subnet: str | None = None
    dst_start_ip: str | None = None
    dst_end_ip: str | None = None
    dst_name: str | None = None
    dst_subnet6: str | None = None
    dst_start_ip6: str | None = None
    dst_end_ip6: str | None = None
    dst_name6: str | None = None

    # Tunnel behavior
    replay: str | None = None
    auto_negotiate: str | None = None

    # Metadata
    comments: str | None = None

    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)


class FGIPsecPolicyPhase2(FGIPsecPhase2):
    """Policy-based Phase 2; its Phase 1 belongs to the policy namespace."""


class FGIPsecPolicyPhase1(FGIPsecPhase1):
    """Policy-based Phase 1 gateway; excluded from interface topology."""
