"""FortiGate switching section declarations."""

from fwmigrate.vendors.fortigate.extraction.switching.fortilink import (
    extract_fortilink_settings,
)
from fwmigrate.vendors.fortigate.extraction.switching.switch import (
    extract_managed_switches,
    extract_software_switches,
    extract_virtual_switches,
)
from fwmigrate.vendors.fortigate.model.switching.local_switch import FGPhysicalSwitch
from fwmigrate.vendors.fortigate.model.switching.policies import (
    FGSwitch8021XPolicy,
    FGSwitchLLDPProfile,
    FGSwitchLocalAccessPolicy,
    FGSwitchPortPolicy,
    FGSwitchQoSPolicy,
    FGSwitchVLANPolicy,
)

from ..schema import SectionSpec, field_shapes, register_section

register_section(
    SectionSpec(
        path="system switch-interface",
        cli_overrides=field_shapes(
            scalars=(
                "intra-switch-policy",
                "vdom",
            ),
            lists=("member",),
        ),
        destination=("switching", "software_switches"),
        inventory_order=8,
        handler=extract_software_switches,
        order=(1, 0),
    )
)

register_section(
    SectionSpec(
        path="system virtual-switch",
        cli_overrides=field_shapes(
            scalars=(
                "physical-switch",
                "span",
                "span-dest-port",
                "span-direction",
                "span-source-port",
            ),
            integers=("vlan",),
        ),
        destination=("switching", "virtual_switches"),
        inventory_order=47,
        handler=extract_virtual_switches,
        order=(52, 0),
    )
)

register_section(
    SectionSpec(
        path="system virtual-switch port",
        cli_overrides=field_shapes(
            scalars=("alias",),
        ),
        destination=("switching", "virtual_switches"),
        inventory_order=48,
        nested_fields=("ports",),
        parent_fields=("name",),
        owner="system virtual-switch",
    )
)

register_section(
    SectionSpec(
        path="system physical-switch",
        cli_fields=(
            "age-enable",
            "age-val",
        ),
        destination=("switching", "physical_switches"),
        inventory_order=49,
        model=FGPhysicalSwitch,
        merge_repeated=True,
        order=(53, 0),
    )
)

register_section(
    SectionSpec(
        path="switch-controller managed-switch",
        cli_overrides=field_shapes(
            scalars=(
                "description",
                "directly-connected",
                "firmware-provision-version",
                "fsw-wan1-admin",
                "fsw-wan1-peer",
                "fsw-wan2-admin",
                "fsw-wan2-peer",
                "mclag-igmp-snooping-aware",
                "name",
                "override-snmp-community",
                "override-snmp-sysinfo",
                "override-snmp-user",
                "owner-vdom",
                "platform",
                "poe-detection-type",
                "poe-pre-standard-detection",
                "sn",
                "status",
                "switch-group",
                "switch-profile",
                "type",
                "version",
            ),
            integers=(
                "dynamic-capability",
                "max-allowed-trunk-members",
            ),
        ),
        destination=("switching", "managed_switches"),
        identity="switch_id",
        inventory_order=341,
        handler=extract_managed_switches,
        order=(105, 0),
    )
)

register_section(
    SectionSpec(
        path="switch-controller fortilink-settings",
        cli_overrides=field_shapes(
            scalars=(
                "fortilink",
                "link-down-flush",
            ),
            integers=("inactive-timer",),
        ),
        destination=("switching", "fortilink_settings"),
        inventory_order=342,
        handler=extract_fortilink_settings,
        order=(106, 0),
    )
)

register_section(
    SectionSpec(
        path="switch-controller fortilink-settings nac-ports",
        cli_overrides=field_shapes(
            scalars=(
                "lan-segment",
                "nac-lan-interface",
                "onboarding-vlan",
                "parent-key",
            ),
            lists=("nac-segment-vlans",),
            integers=("member-change",),
        ),
        destination=("switching", "fortilink_settings"),
        identity=None,
        inventory_order=343,
        nested_fields=("nac_ports",),
        parent_fields=("name",),
        owner="switch-controller fortilink-settings",
    )
)

register_section(
    SectionSpec(
        path="switch-controller security-policy 802-1X",
        cli_fields=(
            "auth-fail-vlan",
            "authserver-timeout-vlan",
            "eap-passthru",
            "guest-vlan",
            "mac-auth-bypass",
            "open-auth",
            "user-group",
        ),
        destination=("switching", "switch_8021x_policies"),
        inventory_order=344,
        model=FGSwitch8021XPolicy,
        merge_repeated=True,
        order=(114, 0),
    )
)

register_section(
    SectionSpec(
        path="switch-controller security-policy local-access",
        cli_fields=(
            "internal-allowaccess",
            "mgmt-allowaccess",
        ),
        destination=("switching", "switch_local_access_policies"),
        inventory_order=345,
        model=FGSwitchLocalAccessPolicy,
        merge_repeated=True,
        order=(115, 0),
    )
)

register_section(
    SectionSpec(
        path="switch-controller managed-switch ports",
        cli_overrides=field_shapes(
            scalars=(
                "access-mode",
                "aggregator-mode",
                "allowed-vlans-all",
                "description",
                "dhcp-snoop-learning-limit-check",
                "dhcp-snooping",
                "edge-port",
                "fgt-peer-device-name",
                "fgt-peer-port-name",
                "igmp-fast-leave",
                "igmp-snooping",
                "isl-local-trunk-name",
                "isl-peer-device-name",
                "isl-peer-device-sn",
                "isl-peer-port-name",
                "lldp-profile",
                "lldp-status",
                "loop-guard",
                "mac-addr",
                "mclag",
                "media-type",
                "poe-pre-standard-detection",
                "poe-status",
                "port-owner",
                "port-security-policy",
                "qos-policy",
                "speed",
                "status",
                "stp-bpdu-guard",
                "stp-root-guard",
                "stp-state",
                "switch-id",
                "trunk",
                "type",
                "vlan",
            ),
            lists=(
                "allowed-vlans",
                "export-tags",
                "members",
                "untagged-vlans",
            ),
            integers=(
                "fiber-port",
                "flap-duration",
                "flap-rate",
                "flap-timeout",
                "fortilink-port",
                "max-bundle",
                "mclag-icl-port",
                "min-bundle",
                "p2p-port",
                "poe-capable",
                "poe-max-power",
                "port-number",
                "port-prefix-type",
                "stacking-port",
            ),
        ),
        destination=("switching", "managed_switches"),
        identity="port_name",
        inventory_order=346,
        nested_fields=("ports",),
        parent_fields=("switch_id",),
        owner="switch-controller managed-switch",
    )
)

register_section(
    SectionSpec(
        path="switch-controller port-policy",
        cli_fields=(
            "bounce-port-link",
            "description",
            "eap-passthru",
            "fortilink",
            "guest-auth-delay",
            "guest-vlan",
            "mac-auth-bypass",
            "qos-policy",
            "radius-timeout-overwrite",
            "user-group",
            "vlan-policy",
        ),
        destination=("switching", "switch_port_policies"),
        inventory_order=361,
        model=FGSwitchPortPolicy,
        merge_repeated=True,
        order=(113, 0),
    )
)

register_section(
    SectionSpec(
        path="switch-controller lldp-profile",
        cli_fields=(
            "auto-isl",
            "auto-isl-hello-timer",
            "auto-isl-port-group",
            "auto-isl-receive-timeout",
            "med-tlvs",
        ),
        destination=("switching", "switch_lldp_profiles"),
        inventory_order=362,
        model=FGSwitchLLDPProfile,
        merge_repeated=True,
        order=(116, 0),
    )
)

register_section(
    SectionSpec(
        path="switch-controller qos qos-policy",
        cli_fields=(
            "default-cos",
            "queue-policy",
        ),
        destination=("switching", "switch_qos_policies"),
        inventory_order=363,
        model=FGSwitchQoSPolicy,
        merge_repeated=True,
        order=(117, 0),
    )
)

register_section(
    SectionSpec(
        path="switch-controller vlan-policy",
        cli_fields=(
            "allowed-vlans",
            "allowed-vlans-all",
            "description",
            "discard-mode",
            "fortilink",
            "untagged-vlans",
            "vlan",
        ),
        destination=("switching", "switch_vlan_policies"),
        inventory_order=364,
        model=FGSwitchVLANPolicy,
        merge_repeated=True,
        order=(118, 0),
    )
)
