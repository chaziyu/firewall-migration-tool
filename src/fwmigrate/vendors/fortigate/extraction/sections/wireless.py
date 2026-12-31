"""FortiGate wireless section declarations."""

from fwmigrate.vendors.fortigate.extraction.wireless.controller import (
    extract_wireless_vaps,
    extract_wireless_wtps,
    extract_wtp_profiles,
)
from fwmigrate.vendors.fortigate.model.wireless.profiles import FGWirelessWIDSProfile

from ..schema import SectionSpec, field_shapes, register_section

register_section(
    SectionSpec(
        path="wireless-controller vap",
        cli_overrides=field_shapes(
            scalars=(
                "Dynamic-vlan",
                "auth",
                "broadcast-ssid",
                "captive-portal-ac-name",
                "dhcp-address-enforcement",
                "dynamic-vlan",
                "eapol-key-retries",
                "encrypt",
                "external-logout",
                "external-web",
                "fast-bss-transition",
                "igmp-snooping",
                "intra-vap-privacy",
                "local-authentication",
                "local-bridging",
                "local-standalone",
                "local-standalone-nat",
                "mpsk",
                "mpsk-profile",
                "multicast-enhance",
                "okc",
                "pmf",
                "portal-message-override-group",
                "portal-type",
                "quarantine",
                "radio-sensitivity",
                "radius-mac-auth",
                "radius-mac-auth-server",
                "radius-server",
                "rates-11a",
                "rates-11ac-ss12",
                "rates-11bg",
                "rates-11n-ss12",
                "schedule",
                "security",
                "ssid",
                "status",
                "tkip-counter-measure",
                "vdom",
                "vlan-pooling",
                "voice-enterprise",
            ),
            lists=(
                "address-group",
                "security-exempt-list",
                "selected-usergroups",
                "usergroup",
            ),
            integers=(
                "dtim",
                "frag-threshold",
                "keyindex",
                "max-clients",
                "max-clients-ap",
                "pmf-assoc-come-back-timeout",
                "pmf-sa-query-retry-timeout",
                "rts-threshold",
                "vlanid",
            ),
        ),
        destination=("wireless", "wireless_vaps"),
        inventory_order=336,
        handler=extract_wireless_vaps,
        order=(101, 0),
    )
)

register_section(
    SectionSpec(
        path="wireless-controller wtp",
        cli_overrides=field_shapes(
            scalars=(
                "admin",
                "allowaccess",
                "comment",
                "image-download",
                "led-state",
                "location",
                "login-passwd-change",
                "mesh-bridge-enable",
                "name",
                "override-allowaccess",
                "override-ip-fragment-preventing",
                "override-lan",
                "override-led-state",
                "override-wan-port-mode",
                "wan-port-mode",
                "wtp-id",
                "wtp-mode",
                "wtp-profile",
            ),
            integers=("index",),
        ),
        destination=("wireless", "wireless_wtps"),
        identity="wtp_id",
        inventory_order=337,
        handler=extract_wireless_wtps,
        order=(102, 0),
    )
)

register_section(
    SectionSpec(
        path="wireless-controller wtp-profile",
        cli_overrides=field_shapes(
            scalars=(
                "ap-country",
                "comment",
                "dtls-policy",
                "energy-efficient-ethernet",
                "handoff-roaming",
                "handoff-rssi",
                "handoff-sta-thresh",
                "ip-fragment-preventing",
                "led-state",
                "lldp",
                "login-passwd-change",
                "max-clients",
                "platform",
                "poe-mode",
                "split-tunneling-acl-local-ap-subnet",
                "split-tunneling-acl-path",
                "tun-mtu-downlink",
                "tun-mtu-uplink",
                "wan-port-mode",
            ),
            lists=("allowaccess",),
        ),
        destination=("wireless", "wtp_profiles"),
        inventory_order=338,
        handler=extract_wtp_profiles,
        order=(103, 0),
    )
)

register_section(
    SectionSpec(
        path="wireless-controller wtp-profile platform",
        cli_overrides=field_shapes(
            scalars=(
                "ddscan",
                "mode",
                "type",
            ),
        ),
        destination=("wireless", "wtp_profiles"),
        identity=None,
        inventory_order=339,
        nested_fields=("platform_config",),
        parent_fields=("name",),
        owner="wireless-controller wtp-profile",
    )
)

register_section(
    SectionSpec(
        path="wireless-controller wids-profile",
        cli_fields=(
            "airjack",
            "ap-scan",
            "ap-scan-passive",
            "asleap-attack",
            "assoc-frame-flood",
            "auth-frame-flood",
            "comment",
            "deauth-broadcast",
            "deauth-flood",
            "disassoc-flood",
            "eapol-fail-flood",
            "eapol-logoff-flood",
            "eapol-start-flood",
            "eapol-succ-flood",
            "fata-jack",
            "invalid-mac-oui",
            "long-duration-attack",
            "netstumbler",
            "null-ssid-probe-resp",
            "omerta",
            "probe-flood",
            "reassoc-flood",
            "rogue-scan",
            "sensor-mode",
            "weak-wep-iv",
            "wellenreiter",
            "wireless-bridge",
        ),
        cli_overrides=field_shapes(
            scalars=(
                "eapol-pre-fail-flood",
                "eapol-pre-succ-flood",
            ),
        ),
        destination=("wireless", "wids_profiles"),
        inventory_order=340,
        model=FGWirelessWIDSProfile,
        merge_repeated=True,
        order=(104, 0),
    )
)
