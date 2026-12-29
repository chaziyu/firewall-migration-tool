from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGWirelessWTPProfilePlatform(FGScopedSourceModel):
    type: str | None = None
    ddscan: str | None = None
    mode: str | None = None


class FGWirelessWIDSProfile(FGScopedSourceModel):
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


class FGWirelessWTPProfile(FGScopedSourceModel):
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
