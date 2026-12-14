"""FortiGate selected section models (network)."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class FGNACPolicy(BaseModel):
    name: str
    vdom: str | None = "root"
    source_path: str = "user nac-policy"
    category: str | None = None
    description: str | None = None
    ems_tag: str | None = None
    family: str | None = None
    firewall_address: str | None = None
    fortivoice_tag: str | None = None
    host: str | None = None
    hw_vendor: str | None = None
    hw_version: str | None = None
    mac: str | None = None
    match_period: int | None = None
    match_type: str | None = None
    os: str | None = None
    severity: list[int] = Field(default_factory=list)
    src: str | None = None
    ssid_policy: str | None = None
    status: str | None = None
    sw_version: str | None = None
    switch_fortilink: str | None = None
    switch_group: list[str] = Field(default_factory=list)
    switch_mac_policy: str | None = None
    type: str | None = None
    user: str | None = None
    user_group: str | None = None
    assign_vlan: str | None = None
    matched_devices: int | None = None
    mode: str | None = None
    onboarding_vlan: str | None = None
    auto_auth: str | None = None
    bounce_nac_port: str | None = None
    inactive_timer: int | None = None
    link_down_flush: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGRouterSettings(BaseModel):
    vdom: str | None = "root"
    hostname: str | None = None
    show_filter: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGSDNProxy(BaseModel):
    name: str
    vdom: str | None = "root"
    password_configured: bool = False
    server: str | None = None
    server_port: int | None = None
    type: str | None = None
    username: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGBGPNeighbor(BaseModel):
    ip: str
    remote_as: int | None = None
    local_as: int | None = None
    interface: str | None = None
    update_source: str | None = None
    description: str | None = None
    shutdown: str | None = None
    bfd: str | None = None
    ebgp_enforce_multihop: str | None = None
    ebgp_multihop_ttl: int | None = None
    next_hop_self: str | None = None
    next_hop_self6: str | None = None
    route_reflector_client: str | None = None
    route_reflector_client6: str | None = None
    soft_reconfiguration: str | None = None
    soft_reconfiguration6: str | None = None
    capability_default_originate: str | None = None
    capability_default_originate6: str | None = None
    capability_graceful_restart: str | None = None
    capability_graceful_restart6: str | None = None
    default_originate_routemap: int | None = None
    route_map_in: str | None = None
    route_map_out: str | None = None
    route_map_in6: str | None = None
    route_map_out6: str | None = None
    prefix_list_in: str | None = None
    prefix_list_out: str | None = None
    prefix_list_in6: str | None = None
    prefix_list_out6: str | None = None
    filter_list_in: str | None = None
    filter_list_out: str | None = None
    distribute_list_in: str | None = None
    distribute_list_out: str | None = None
    neighbor_group: str | None = None
    keep_alive_timer: int | None = None
    holdtime_timer: int | None = None
    connect_timer: int | None = None
    weight: int | None = None
    advertisement_interval: int | None = None
    allowas_in: int | None = None
    allowas_in6: int | None = None
    maximum_prefix: int | None = None
    maximum_prefix6: int | None = None
    passive: str | None = None
    remove_private_as: str | None = None
    remove_private_as6: str | None = None
    as_override: str | None = None
    attribute_unchanged: str | None = None
    activate: str | None = None
    activate6: str | None = None
    additional_path: str | None = None
    additional_path6: str | None = None
    password_configured: bool = False
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGBGPNetwork(BaseModel):
    id: int | None = None
    prefix: str | None = None
    prefix6: str | None = None
    route_map: str | None = None
    backdoor: str | None = None
    network_import_check: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGBGPRedistribute(BaseModel):
    name: str
    status: str | None = None
    route_map: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGRouterBGP(BaseModel):
    vdom: str | None = "root"
    bgp_as: int | None = None
    router_id: str | None = None
    keepalive_timer: int | None = None
    holdtime_timer: int | None = None
    distance_external: int | None = None
    distance_internal: int | None = None
    distance_local: int | None = None
    ebgp_multipath: str | None = None
    ibgp_multipath: str | None = None
    additional_path: str | None = None
    additional_path6: str | None = None
    graceful_restart: str | None = None
    graceful_restart_time: int | None = None
    graceful_stalepath_time: int | None = None
    graceful_update_delay: int | None = None
    scan_time: int | None = None
    always_compare_med: str | None = None
    deterministic_med: str | None = None
    bestpath_as_path_ignore: str | None = None
    bestpath_cmp_routerid: str | None = None
    bestpath_med_confed: str | None = None
    bestpath_med_missing_as_worst: str | None = None
    client_to_client_reflection: str | None = None
    confederation_identifier: str | None = None
    enforce_first_as: str | None = None
    fast_external_failover: str | None = None
    log_neighbour_changes: str | None = None
    network_import_check: str | None = None
    synchronization: str | None = None
    tag_resolve_mode: str | None = None
    neighbors: list[FGBGPNeighbor] = Field(default_factory=list)
    neighbor_groups: list[FGBGPNeighbor] = Field(default_factory=list)
    networks: list[FGBGPNetwork] = Field(default_factory=list)
    networks6: list[FGBGPNetwork] = Field(default_factory=list)
    redistribute: list[FGBGPRedistribute] = Field(default_factory=list)
    redistribute6: list[FGBGPRedistribute] = Field(default_factory=list)
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGOSPFArea(BaseModel):
    id: str
    type: str | None = None
    default_cost: int | None = None
    authentication: str | None = None
    shortcut: str | None = None
    nssa_translator_role: str | None = None
    nssa_default_information_originate: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGOSPFInterface(BaseModel):
    name: str
    interface: str | None = None
    ip: str | None = None
    authentication: str | None = None
    network_type: str | None = None
    cost: int | None = None
    priority: int | None = None
    hello_interval: int | None = None
    dead_interval: int | None = None
    retransmit_interval: int | None = None
    transmit_delay: int | None = None
    mtu: int | None = None
    mtu_ignore: str | None = None
    bfd: str | None = None
    status: str | None = None
    auth_key_configured: bool = False
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGOSPFNetwork(BaseModel):
    id: int | None = None
    prefix: str | None = None
    area: str | None = None
    comments: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGOSPFRedistribute(BaseModel):
    name: str
    status: str | None = None
    metric: int | None = None
    metric_type: str | None = None
    tag: int | None = None
    routemap: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGRouterOSPF(BaseModel):
    vdom: str | None = "root"
    router_id: str | None = None
    default_information_originate: str | None = None
    default_information_metric: int | None = None
    default_information_metric_type: str | None = None
    default_information_route_map: str | None = None
    auto_cost_ref_bandwidth: int | None = None
    distance: int | None = None
    distance_external: int | None = None
    distance_inter_area: int | None = None
    distance_intra_area: int | None = None
    abr_type: str | None = None
    rfc1583_compatible: str | None = None
    log_neighbour_changes: str | None = None
    bfd: str | None = None
    restart_mode: str | None = None
    areas: list[FGOSPFArea] = Field(default_factory=list)
    ospf_interfaces: list[FGOSPFInterface] = Field(default_factory=list)
    networks: list[FGOSPFNetwork] = Field(default_factory=list)
    redistribute: list[FGOSPFRedistribute] = Field(default_factory=list)
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGRouterOSPF6(BaseModel):
    vdom: str | None = "root"
    router_id: str | None = None
    default_information_originate: str | None = None
    default_information_metric: int | None = None
    default_information_metric_type: str | None = None
    default_information_route_map: str | None = None
    auto_cost_ref_bandwidth: int | None = None
    abr_type: str | None = None
    log_neighbour_changes: str | None = None
    bfd: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGRouterRIP(BaseModel):
    vdom: str | None = "root"
    version: str | None = None
    default_information_originate: str | None = None
    default_metric: int | None = None
    update_timer: int | None = None
    timeout_timer: int | None = None
    garbage_timer: int | None = None
    max_out_metric: int | None = None
    recv_buffer_size: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGPolicyRoute(BaseModel):
    seq_num: int | None = None
    vdom: str | None = "root"
    address_family: str = "ipv4"
    input_device: list[str] = Field(default_factory=list)
    input_device_negate: str | None = None
    src: list[str] = Field(default_factory=list)
    srcaddr: list[str] = Field(default_factory=list)
    src_negate: str | None = None
    dst: list[str] = Field(default_factory=list)
    dstaddr: list[str] = Field(default_factory=list)
    dst_negate: str | None = None
    action: str | None = None
    protocol: int | None = None
    start_port: int | None = None
    end_port: int | None = None
    start_source_port: int | None = None
    end_source_port: int | None = None
    gateway: str | None = None
    output_device: str | None = None
    tos: int | None = None
    tos_mask: int | None = None
    status: str | None = None
    comments: str | None = None
    internet_service_id: list[str] = Field(default_factory=list)
    internet_service_custom: list[str] = Field(default_factory=list)
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGPrefixListRule(BaseModel):
    id: int | None = None
    action: str | None = None
    prefix: str | None = None
    prefix6: str | None = None
    ge: int | None = None
    le: int | None = None
    flags: int | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGPrefixList(BaseModel):
    name: str
    vdom: str | None = "root"
    address_family: str = "ipv4"
    comments: str | None = None
    rules: list[FGPrefixListRule] = Field(default_factory=list)
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGRouteMapRule(BaseModel):
    id: int | None = None
    action: str | None = None
    match_as_path: str | None = None
    match_community: str | None = None
    match_community_exact: str | None = None
    match_interface: str | None = None
    match_ip_address: str | None = None
    match_ip_nexthop: str | None = None
    match_ip6_address: str | None = None
    match_ip6_nexthop: str | None = None
    match_metric: int | None = None
    match_origin: str | None = None
    match_route_type: str | None = None
    match_tag: int | None = None
    match_vrf: int | None = None
    set_aggregator_as: str | None = None
    set_aggregator_ip: str | None = None
    set_aspath: str | None = None
    set_aspath_action: str | None = None
    set_atomic_aggregate: str | None = None
    set_community: str | None = None
    set_community_additive: str | None = None
    set_community_delete: str | None = None
    set_dampening_max_suppress: str | None = None
    set_extcommunity_rt: str | None = None
    set_extcommunity_soo: str | None = None
    set_ip_nexthop: str | None = None
    set_ip6_nexthop: str | None = None
    set_ip6_nexthop_local: str | None = None
    set_local_preference: int | None = None
    set_metric: int | None = None
    set_metric_type: str | None = None
    set_origin: str | None = None
    set_origin_as: int | None = None
    set_originator_id: str | None = None
    set_route_tag: str | None = None
    set_tag: int | None = None
    set_weight: int | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGRouteMap(BaseModel):
    name: str
    vdom: str | None = "root"
    comments: str | None = None
    rules: list[FGRouteMapRule] = Field(default_factory=list)
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGASPathListRule(BaseModel):
    id: int | None = None
    action: str | None = None
    regexp: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGASPathList(BaseModel):
    name: str
    vdom: str | None = "root"
    rules: list[FGASPathListRule] = Field(default_factory=list)
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGCommunityListRule(BaseModel):
    id: int | None = None
    action: str | None = None
    match: str | None = None
    regexp: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGCommunityList(BaseModel):
    name: str
    vdom: str | None = "root"
    type: str | None = None
    rules: list[FGCommunityListRule] = Field(default_factory=list)
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGMulticastInterface(BaseModel):
    name: str
    pim_mode: str | None = None
    dr_priority: int | None = None
    hello_interval: int | None = None
    hello_holdtime: int | None = None
    igmp_version: int | None = None
    ttl_threshold: int | None = None
    passive: str | None = None
    multicast_flow: str | None = None
    static_group: str | None = None
    rpf_nbr_fail_back: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGRouterMulticast(BaseModel):
    vdom: str | None = "root"
    multicast_routing: str | None = None
    route_limit: int | None = None
    route_threshold: int | None = None
    interfaces: list[FGMulticastInterface] = Field(default_factory=list)
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGIPAMExclusion(BaseModel):
    id: int | None = None
    exclude_subnet: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGIPAMPool(BaseModel):
    name: str
    subnet: str | None = None
    description: str | None = None
    exclusions: list[FGIPAMExclusion] = Field(default_factory=list)
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGIPAMRule(BaseModel):
    name: str
    device: list[str] = Field(default_factory=list)
    interface: list[str] = Field(default_factory=list)
    role: str | None = None
    dhcp: str | None = None
    pool: str | None = None
    description: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGSystemIPAM(BaseModel):
    vdom: str | None = "root"
    status: str | None = None
    server_type: str | None = None
    pool_subnet: str | None = None
    manage_lan_addresses: str | None = None
    manage_lan_extension_addresses: str | None = None
    manage_ssid_addresses: str | None = None
    pools: list[FGIPAMPool] = Field(default_factory=list)
    rules: list[FGIPAMRule] = Field(default_factory=list)
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGFortiExtender(BaseModel):
    name: str
    vdom: str | None = "root"
    id: int | None = None
    sn: str | None = None
    authorized: str | None = None
    admin: str | None = None
    ext_name: str | None = None
    description: str | None = None
    role: str | None = None
    mode: str | None = None
    wan_extension: str | None = None
    lan_extension: str | None = None
    device_id: str | None = None
    extension_type: str | None = None
    profile: str | None = None
    quota_limit: int | None = None
    billing_start_day: int | None = None
    override_allowaccess: str | None = None
    login_password_change: str | None = None
    login_password_configured: bool = False
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGTrafficShaper(BaseModel):
    name: str
    vdom: str | None = "root"
    guaranteed_bandwidth: int | None = None
    maximum_bandwidth: int | None = None
    bandwidth_unit: str | None = None
    priority: str | None = None
    per_policy: str | None = None
    diffserv: str | None = None
    diffservcode: str | None = None
    dscp_marking_method: str | None = None
    exceed_bandwidth: str | None = None
    exceed_dscp: str | None = None
    maximum_dscp: str | None = None
    overhead: int | None = None
    cos_marking_method: int | None = None
    cos: str | None = None
    exceed_cos: str | None = None
    maximum_cos: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGLDBMonitor(BaseModel):
    name: str
    vdom: str | None = "root"
    type: str | None = None
    interval: int | None = None
    timeout: int | None = None
    retry: int | None = None
    port: int | None = None
    src_ip: str | None = None
    http_get: str | None = None
    http_match: str | None = None
    http_max_redirects: int | None = None
    dns_protocol: str | None = None
    dns_request_domain: str | None = None
    dns_match_ip: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGWirelessVAP(BaseModel):
    name: str
    vdom: str | None = "root"
    ssid: str | None = None
    status: str | None = None
    broadcast_ssid: str | None = None
    security: str | None = None
    encrypt: str | None = None
    auth: str | None = None
    passphrase_configured: bool = False
    radius_server: str | None = None
    radius_mac_auth: str | None = None
    radius_mac_auth_server: str | None = None
    usergroup: list[str] = Field(default_factory=list)
    selected_usergroups: list[str] = Field(default_factory=list)
    security_exempt_list: list[str] = Field(default_factory=list)
    address_group: list[str] = Field(default_factory=list)
    local_standalone: str | None = None
    local_standalone_nat: str | None = None
    local_bridging: str | None = None
    local_authentication: str | None = None
    intra_vap_privacy: str | None = None
    schedule: str | None = None
    vlanid: int | None = None
    max_clients: int | None = None
    max_clients_ap: int | None = None
    portal_type: str | None = None
    portal_message_override_group: str | None = None
    external_web: str | None = None
    external_logout: str | None = None
    captive_portal_ac_name: str | None = None
    pmf: str | None = None
    okc: str | None = None
    voice_enterprise: str | None = None
    fast_bss_transition: str | None = None
    dynamic_vlan: str | None = None
    vlan_pooling: str | None = None
    multicast_enhance: str | None = None
    igmp_snooping: str | None = None
    dhcp_address_enforcement: str | None = None
    mpsk: str | None = None
    mpsk_profile: str | None = None
    quarantine: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGWirelessWTP(BaseModel):
    wtp_id: str
    vdom: str | None = "root"
    name: str | None = None
    index: int | None = None
    admin: str | None = None
    wtp_profile: str | None = None
    wtp_mode: str | None = None
    location: str | None = None
    comment: str | None = None
    login_passwd_change: str | None = None
    login_passwd_configured: bool = False
    override_ip_fragment_preventing: str | None = None
    override_wan_port_mode: str | None = None
    wan_port_mode: str | None = None
    override_lan: str | None = None
    override_led_state: str | None = None
    led_state: str | None = None
    override_allowaccess: str | None = None
    allowaccess: str | None = None
    image_download: str | None = None
    mesh_bridge_enable: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGWirelessWTPProfilePlatform(BaseModel):
    type: str | None = None
    ddscan: str | None = None
    mode: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGWirelessWTPProfile(BaseModel):
    name: str
    vdom: str | None = "root"
    platform: str | None = None
    platform_config: FGWirelessWTPProfilePlatform | None = None
    comment: str | None = None
    login_passwd_change: str | None = None
    login_passwd_configured: bool = False
    allowaccess: list[str] = Field(default_factory=list)
    dtls_policy: str | None = None
    max_clients: str | None = None
    handoff_rssi: str | None = None
    handoff_sta_thresh: str | None = None
    handoff_roaming: str | None = None
    ap_country: str | None = None
    ip_fragment_preventing: str | None = None
    tun_mtu_uplink: str | None = None
    tun_mtu_downlink: str | None = None
    split_tunneling_acl_path: str | None = None
    split_tunneling_acl_local_ap_subnet: str | None = None
    energy_efficient_ethernet: str | None = None
    led_state: str | None = None
    poe_mode: str | None = None
    wan_port_mode: str | None = None
    lldp: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGWirelessWIDSProfile(BaseModel):
    name: str
    vdom: str | None = "root"
    comment: str | None = None
    sensor_mode: str | None = None
    ap_scan: str | None = None
    ap_scan_passive: str | None = None
    wireless_bridge: str | None = None
    deauth_broadcast: str | None = None
    null_ssid_probe_resp: str | None = None
    long_duration_attack: str | None = None
    invalid_mac_oui: str | None = None
    weak_wep_iv: str | None = None
    auth_frame_flood: str | None = None
    assoc_frame_flood: str | None = None
    reassoc_flood: str | None = None
    probe_flood: str | None = None
    disassoc_flood: str | None = None
    deauth_flood: str | None = None
    eapol_start_flood: str | None = None
    eapol_logoff_flood: str | None = None
    eapol_succ_flood: str | None = None
    eapol_fail_flood: str | None = None
    asleap_attack: str | None = None
    airjack: str | None = None
    fata_jack: str | None = None
    omerta: str | None = None
    wellenreiter: str | None = None
    netstumbler: str | None = None
    rogue_scan: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGManagedSwitchPort(BaseModel):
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
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGManagedSwitch(BaseModel):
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
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGFortiLinkNACPorts(BaseModel):
    onboarding_vlan: str | None = None
    lan_segment: str | None = None
    nac_lan_interface: str | None = None
    nac_segment_vlans: list[str] = Field(default_factory=list)
    parent_key: str | None = None
    member_change: int | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGFortiLinkSettings(BaseModel):
    name: str
    vdom: str | None = None
    fortilink: str | None = None
    inactive_timer: int | None = None
    link_down_flush: str | None = None
    nac_ports: FGFortiLinkNACPorts | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGSwitch8021XPolicy(BaseModel):
    name: str
    vdom: str | None = "root"
    user_group: list[str] = Field(default_factory=list)
    mac_auth_bypass: str | None = None
    open_auth: str | None = None
    eap_passthru: str | None = None
    guest_vlan: str | None = None
    auth_fail_vlan: str | None = None
    authserver_timeout_vlan: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGSwitchLocalAccessPolicy(BaseModel):
    name: str
    vdom: str | None = "root"
    mgmt_allowaccess: list[str] = Field(default_factory=list)
    internal_allowaccess: list[str] = Field(default_factory=list)
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGSwitchPortPolicy(BaseModel):
    name: str
    vdom: str | None = "root"
    description: str | None = None
    fortilink: str | None = None
    qos_policy: str | None = None
    vlan_policy: str | None = None
    bounce_port_link: str | None = None
    user_group: list[str] = Field(default_factory=list)
    guest_vlan: str | None = None
    guest_auth_delay: int | None = None
    mac_auth_bypass: str | None = None
    eap_passthru: str | None = None
    radius_timeout_overwrite: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGSwitchLLDPProfile(BaseModel):
    name: str
    vdom: str | None = "root"
    med_tlvs: list[str] = Field(default_factory=list)
    auto_isl: str | None = None
    auto_isl_hello_timer: int | None = None
    auto_isl_receive_timeout: int | None = None
    auto_isl_port_group: int | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGSwitchQoSPolicy(BaseModel):
    name: str
    vdom: str | None = "root"
    default_cos: int | None = None
    queue_policy: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGSwitchVLANPolicy(BaseModel):
    name: str
    vdom: str | None = "root"
    description: str | None = None
    fortilink: str | None = None
    vlan: str | None = None
    allowed_vlans: list[str] = Field(default_factory=list)
    untagged_vlans: list[str] = Field(default_factory=list)
    allowed_vlans_all: str | None = None
    discard_mode: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)
