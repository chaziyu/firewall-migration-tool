from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGManagedSwitchPort(FGScopedSourceModel):
    port_name: str
    switch_id: str | None = None
    port_owner: str | None = None
    port_number: int | None = None
    port_prefix_type: int | None = None
    speed: str | None = None
    status: str | None = None
    poe_status: str | None = None
    poe_pre_standard_detection: str | None = None
    poe_max_power: int | None = None
    vlan: str | None = None
    allowed_vlans: list[str] = Field(default_factory=list)
    untagged_vlans: list[str] = Field(default_factory=list)
    allowed_vlans_all: str | None = None
    stp_state: str | None = None
    stp_root_guard: str | None = None
    stp_bpdu_guard: str | None = None
    edge_port: str | None = None
    loop_guard: str | None = None
    dhcp_snooping: str | None = None
    igmp_snooping: str | None = None
    igmp_fast_leave: str | None = None
    qos_policy: str | None = None
    port_security_policy: str | None = None
    lldp_profile: str | None = None
    lldp_status: str | None = None
    type: str | None = None
    trunk: str | None = None
    members: list[str] = Field(default_factory=list)
    mclag: str | None = None
    min_bundle: int | None = None
    max_bundle: int | None = None
    isl_local_trunk_name: str | None = None
    isl_peer_device_name: str | None = None
    isl_peer_device_sn: str | None = None
    isl_peer_port_name: str | None = None
    fgt_peer_device_name: str | None = None
    fgt_peer_port_name: str | None = None
    description: str | None = None
    access_mode: str | None = None
    fortilink_port: int | None = None
    mclag_icl_port: int | None = None
    p2p_port: int | None = None
    stacking_port: int | None = None
    poe_capable: int | None = None
    fiber_port: int | None = None
    media_type: str | None = None
    aggregator_mode: str | None = None
    export_tags: list[str] = Field(default_factory=list)


class FGManagedSwitch(FGScopedSourceModel):
    switch_id: str
    vdom: str | None = "root"
    name: str | None = None
    sn: str | None = None
    fsw_wan1_peer: str | None = None
    fsw_wan1_admin: str | None = None
    fsw_wan2_peer: str | None = None
    fsw_wan2_admin: str | None = None
    version: str | None = None
    poe_pre_standard_detection: str | None = None
    poe_detection_type: str | None = None
    max_allowed_trunk_members: int | None = None
    dynamic_capability: int | None = None
    directly_connected: str | None = None
    switch_profile: str | None = None
    switch_group: str | None = None
    status: str | None = None
    platform: str | None = None
    firmware_provision_version: str | None = None
    override_snmp_sysinfo: str | None = None
    override_snmp_community: str | None = None
    override_snmp_user: str | None = None
    description: str | None = None
    type: str | None = None
    owner_vdom: str | None = None
    mclag_igmp_snooping_aware: str | None = None
    ports: list[FGManagedSwitchPort] = Field(default_factory=list)
