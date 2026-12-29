from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGWirelessVAP(FGScopedSourceModel):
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


class FGWirelessWTP(FGScopedSourceModel):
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
