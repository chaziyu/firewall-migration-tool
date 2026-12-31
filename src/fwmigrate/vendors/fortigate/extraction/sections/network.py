"""FortiGate network section declarations."""

from fwmigrate.vendors.fortigate.extraction.network.dhcp import (
    extract_dhcp6_servers,
    extract_dhcp_servers,
)
from fwmigrate.vendors.fortigate.extraction.network.fortiextender import (
    extract_fortiextenders,
)
from fwmigrate.vendors.fortigate.extraction.network.interface import extract_interfaces
from fwmigrate.vendors.fortigate.extraction.network.ipam import extract_ipam_settings
from fwmigrate.vendors.fortigate.extraction.network.sdn import extract_sdn_proxies
from fwmigrate.vendors.fortigate.extraction.network.sdwan import extract_sdwan_settings
from fwmigrate.vendors.fortigate.extraction.network.traffic_shaping import (
    extract_shaping_policies,
    extract_shaping_profiles,
    extract_traffic_classes,
)
from fwmigrate.vendors.fortigate.extraction.network.zone import extract_zones
from fwmigrate.vendors.fortigate.model.network.traffic_shaping import (
    FGPerIPShaper,
    FGTrafficShaper,
)

from ..schema import SectionSpec, field_shapes, register_section

register_section(
    SectionSpec(
        path="system interface",
        cli_overrides=field_shapes(
            scalars=(
                "aggregate-type",
                "alias",
                "auto-auth-extension-device",
                "dedicated-to",
                "defaultgw",
                "description",
                "device-identification",
                "dhcp-relay-ip",
                "dhcp-relay-service",
                "fortilink",
                "fortilink-neighbor-detect",
                "fortilink-split-interface",
                "ike-saml-server",
                "interface",
                "ip",
                "ip-managed-by-fortiipam",
                "lacp-mode",
                "lacp-speed",
                "lldp-reception",
                "lldp-transmission",
                "management-ip",
                "mode",
                "monitor-bandwidth",
                "mtu-override",
                "netflow-sampler",
                "remote-ip",
                "role",
                "secondary-IP",
                "speed",
                "src-check",
                "status",
                "type",
                "vdom",
                "vlanforward",
            ),
            lists=(
                "allowaccess",
                "dns-server-protocol",
                "fail-alert-interfaces",
                "fail-detect-option",
                "member",
                "security-groups",
            ),
            integers=(
                "dhcp-renew-time",
                "distance",
                "estimated-downstream-bandwidth",
                "estimated-upstream-bandwidth",
                "fortilink-backup-link",
                "ha-priority",
                "link-down-delay",
                "link-up-delay",
                "min-links",
                "mtu",
                "priority",
                "snmp-index",
                "tcp-mss",
                "vlanid",
                "vrf",
                "weight",
            ),
        ),
        destination=("network", "interfaces"),
        inventory_order=7,
        handler=extract_interfaces,
        order=(0, 0),
    )
)

register_section(
    SectionSpec(
        path="system dhcp6 server",
        cli_overrides=field_shapes(
            scalars=(
                "dns-search-list",
                "dns-server1",
                "dns-server2",
                "dns-server3",
                "dns-server4",
                "dns-service",
                "domain",
                "interface",
                "ip-mode",
                "prefix-mode",
                "rapid-commit",
                "status",
                "subnet",
            ),
            integers=("lease-time",),
        ),
        destination=("network", "dhcp_servers"),
        identity="id",
        inventory_order=43,
        filter_field="address_family",
        filter_value="ipv6",
        handler=extract_dhcp6_servers,
        order=(51, 0),
    )
)

register_section(
    SectionSpec(
        path="system dhcp6 server ip-range",
        cli_overrides=field_shapes(
            scalars=(
                "end-ip",
                "start-ip",
            ),
        ),
        destination=("network", "dhcp_servers"),
        identity="id",
        inventory_order=44,
        nested_fields=("ip_ranges",),
        parent_fields=("id",),
        filter_field="address_family",
        filter_value="ipv6",
        owner="system dhcp6 server",
    )
)

register_section(
    SectionSpec(
        path="system dhcp6 server prefix-range",
        cli_overrides=field_shapes(
            scalars=(
                "end-prefix",
                "start-prefix",
            ),
            integers=("prefix-length",),
        ),
        destination=("network", "dhcp_servers"),
        identity="id",
        inventory_order=45,
        nested_fields=("prefix_ranges",),
        parent_fields=("id",),
        filter_field="address_family",
        filter_value="ipv6",
        owner="system dhcp6 server",
    )
)

register_section(
    SectionSpec(
        path="system dhcp6 server options",
        cli_overrides=field_shapes(
            scalars=(
                "ip6",
                "type",
                "value",
            ),
            integers=("code",),
        ),
        destination=("network", "dhcp_servers"),
        identity="id",
        inventory_order=46,
        nested_fields=("options",),
        parent_fields=("id",),
        filter_field="address_family",
        filter_value="ipv6",
        owner="system dhcp6 server",
    )
)

register_section(
    SectionSpec(
        path="system sdn-proxy",
        cli_overrides=field_shapes(
            scalars=(
                "server",
                "type",
                "username",
            ),
            integers=("server-port",),
        ),
        destination=("network", "sdn_proxies"),
        inventory_order=61,
        handler=extract_sdn_proxies,
        order=(33, 0),
    )
)

register_section(
    SectionSpec(
        path="system interface secondaryip",
        cli_overrides=field_shapes(
            scalars=("ip",),
            lists=("allowaccess",),
            integers=("ha-priority",),
        ),
        destination=("network", "interfaces"),
        identity="id",
        inventory_order=67,
        nested_fields=("secondary_ips",),
        parent_fields=("name",),
        owner="system interface",
    )
)

register_section(
    SectionSpec(
        path="system interface ipv6",
        cli_overrides=field_shapes(
            scalars=(
                "dhcp6-prefix-delegation",
                "ip6-address",
                "ip6-dns-server-override",
                "ip6-manage-flag",
                "ip6-mode",
                "ip6-other-flag",
                "ip6-send-adv",
            ),
            lists=("ip6-allowaccess",),
            integers=("ip6-default-life",),
        ),
        destination=("network", "interfaces"),
        identity=None,
        inventory_order=68,
        nested_fields=("ipv6",),
        parent_fields=("name",),
        owner="system interface",
    )
)

register_section(
    SectionSpec(
        path="system zone",
        cli_overrides=field_shapes(
            scalars=(
                "description",
                "intrazone",
            ),
            lists=("interface",),
        ),
        destination=("network", "zones"),
        inventory_order=69,
        handler=extract_zones,
        order=(2, 0),
    )
)

register_section(
    SectionSpec(
        path="system zone tagging",
        cli_overrides=field_shapes(
            scalars=("category",),
            lists=("tags",),
        ),
        destination=("network", "zones"),
        inventory_order=70,
        nested_fields=("tagging",),
        parent_fields=("name",),
        owner="system zone",
    )
)

register_section(
    SectionSpec(
        path="firewall shaping-policy",
        cli_overrides=field_shapes(
            scalars=(
                "per-ip-shaper",
                "schedule",
                "status",
                "traffic-shaper",
                "traffic-shaper-reverse",
            ),
            lists=(
                "dstaddr",
                "dstintf",
                "service",
                "srcaddr",
                "srcintf",
            ),
            integers=("id",),
        ),
        destination=("network", "shaping_policies"),
        identity="policy_id",
        inventory_order=104,
        handler=extract_shaping_policies,
        order=(18, 0),
    )
)

register_section(
    SectionSpec(
        path="firewall shaper per-ip-shaper",
        cli_fields=(
            "bandwidth-unit",
            "diffserv-forward",
            "diffserv-reverse",
            "diffservcode-forward",
            "diffservcode-rev",
            "max-bandwidth",
            "max-concurrent-session",
            "max-concurrent-tcp-session",
            "max-concurrent-udp-session",
        ),
        destination=("network", "per_ip_shapers"),
        inventory_order=122,
        model=FGPerIPShaper,
        order=(17, 0),
    )
)

register_section(
    SectionSpec(
        path="firewall shaping-profile",
        cli_overrides=field_shapes(
            scalars=(
                "comment",
                "type",
            ),
            integers=("default-class-id",),
        ),
        destination=("network", "shaping_profiles"),
        inventory_order=123,
        handler=extract_shaping_profiles,
        order=(19, 0),
    )
)

register_section(
    SectionSpec(
        path="firewall shaping-profile shaping-entries",
        cli_overrides=field_shapes(
            scalars=("priority",),
            integers=(
                "class-id",
                "guaranteed-bandwidth-percentage",
                "maximum-bandwidth-percentage",
            ),
        ),
        destination=("network", "shaping_profiles"),
        identity="id",
        inventory_order=124,
        nested_fields=("shaping_entries",),
        parent_fields=("name",),
        owner="firewall shaping-profile",
    )
)

register_section(
    SectionSpec(
        path="firewall traffic-class",
        cli_overrides=field_shapes(
            scalars=("class-name",),
        ),
        destination=("network", "traffic_classes"),
        identity="class_id",
        inventory_order=125,
        handler=extract_traffic_classes,
        order=(20, 0),
    )
)

register_section(
    SectionSpec(
        path="system dhcp server",
        cli_overrides=field_shapes(
            scalars=(
                "default-gateway",
                "dns-server1",
                "dns-server2",
                "dns-server3",
                "dns-server4",
                "dns-service",
                "interface",
                "ip-mode",
                "netmask",
                "ntp-server1",
                "ntp-server2",
                "ntp-server3",
                "ntp-service",
                "relay-agent",
                "server-type",
                "status",
                "timezone",
                "timezone-option",
                "vci-match",
            ),
            lists=("vci-string",),
            integers=("lease-time",),
        ),
        destination=("network", "dhcp_servers"),
        identity="id",
        inventory_order=132,
        filter_field="address_family",
        filter_value="ipv4",
        handler=extract_dhcp_servers,
        order=(22, 0),
    )
)

register_section(
    SectionSpec(
        path="system dhcp server ip-range",
        cli_overrides=field_shapes(
            scalars=(
                "end-ip",
                "start-ip",
            ),
            integers=("lease-time",),
        ),
        destination=("network", "dhcp_servers"),
        identity="id",
        inventory_order=133,
        nested_fields=("ip_ranges",),
        parent_fields=("id",),
        filter_field="address_family",
        filter_value="ipv4",
        owner="system dhcp server",
    )
)

register_section(
    SectionSpec(
        path="system dhcp server exclude-range",
        cli_overrides=field_shapes(
            scalars=(
                "end-ip",
                "start-ip",
            ),
            integers=("lease-time",),
        ),
        destination=("network", "dhcp_servers"),
        identity="id",
        inventory_order=134,
        nested_fields=("exclude_ranges",),
        parent_fields=("id",),
        filter_field="address_family",
        filter_value="ipv4",
        owner="system dhcp server",
    )
)

register_section(
    SectionSpec(
        path="system dhcp server reserved-address",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "description",
                "ip",
                "mac",
                "type",
            ),
        ),
        destination=("network", "dhcp_servers"),
        identity="id",
        inventory_order=135,
        nested_fields=("reserved_addresses",),
        parent_fields=("id",),
        filter_field="address_family",
        filter_value="ipv4",
        owner="system dhcp server",
    )
)

register_section(
    SectionSpec(
        path="system sdwan",
        cli_overrides=field_shapes(
            scalars=(
                "load-balance-mode",
                "status",
            ),
        ),
        destination=("network", "sdwan_settings"),
        identity=None,
        inventory_order=136,
        handler=extract_sdwan_settings,
        order=(130, 0),
    )
)

register_section(
    SectionSpec(
        path="system sdwan zone",
        cli_overrides=field_shapes(
            scalars=(
                "advpn-health-check",
                "advpn-select",
                "service-sla-tie-break",
            ),
            integers=("minimum-sla-meet-members",),
        ),
        destination=("network", "sdwan_settings"),
        inventory_order=137,
        nested_fields=("zones",),
        owner="system sdwan",
    )
)

register_section(
    SectionSpec(
        path="system sdwan members",
        cli_overrides=field_shapes(
            scalars=(
                "gateway",
                "gateway6",
                "interface",
                "preferred-source",
                "source",
                "source6",
                "status",
                "zone",
            ),
            integers=(
                "cost",
                "ingress-spillover-threshold",
                "priority",
                "priority6",
                "spillover-threshold",
                "transport-group",
                "volume-ratio",
                "weight",
            ),
        ),
        destination=("network", "sdwan_settings"),
        identity="seq_num",
        inventory_order=138,
        nested_fields=("members",),
        owner="system sdwan",
    )
)

register_section(
    SectionSpec(
        path="system sdwan health-check",
        cli_overrides=field_shapes(
            scalars=(
                "detect-mode",
                "probe-packets",
                "protocol",
                "server",
                "source",
                "system-dns",
                "update-static-route",
            ),
            integers=(
                "failtime",
                "interval",
                "jitter-threshold",
                "latency-threshold",
                "packetloss-threshold",
                "probe-timeout",
                "recoverytime",
            ),
            integer_lists=("members",),
        ),
        destination=("network", "sdwan_settings"),
        inventory_order=139,
        nested_fields=("health_checks",),
        owner="system sdwan",
    )
)

register_section(
    SectionSpec(
        path="system sdwan health-check sla",
        cli_overrides=field_shapes(
            integers=(
                "jitter-threshold",
                "latency-threshold",
                "packetloss-threshold",
            ),
        ),
        destination=("network", "sdwan_settings"),
        identity="id",
        inventory_order=140,
        nested_fields=("health_checks", "sla"),
        parent_fields=(None, "name"),
        owner="system sdwan",
    )
)

register_section(
    SectionSpec(
        path="system sdwan service sla",
        cli_overrides=field_shapes(
            integers=("id",),
        ),
        destination=("network", "sdwan_settings"),
        identity="health_check",
        inventory_order=141,
        nested_fields=("services", "sla"),
        parent_fields=("", "id"),
        owner="system sdwan",
    )
)

register_section(
    SectionSpec(
        path="system sdwan service",
        cli_overrides=field_shapes(
            scalars=(
                "addr-mode",
                "dst-negate",
                "hash-mode",
                "internet-service",
                "link-cost-factor",
                "load-balance",
                "mode",
                "name",
                "sla-compare-method",
                "sla-stickiness",
                "src-negate",
                "status",
                "tie-break",
                "use-shortcut-sla",
            ),
            lists=(
                "dst",
                "dst6",
                "health-check",
                "internet-service-name",
                "priority-zone",
                "src",
                "src6",
            ),
            integers=(
                "end-port",
                "end-src-port",
                "hold-down-time",
                "link-cost-threshold",
                "protocol",
                "start-port",
                "start-src-port",
            ),
            integer_lists=(
                "internet-service-app-ctrl",
                "priority-members",
            ),
        ),
        destination=("network", "sdwan_settings"),
        identity="id",
        inventory_order=142,
        nested_fields=("services",),
        owner="system sdwan",
    )
)

register_section(
    SectionSpec(
        path="system virtual-wan-link",
        cli_overrides=field_shapes(
            scalars=(
                "load-balance-mode",
                "status",
            ),
        ),
        destination=("network", "virtual_wan_links"),
        identity=None,
        inventory_order=143,
        owner="system sdwan",
    )
)

register_section(
    SectionSpec(
        path="system virtual-wan-link members",
        cli_overrides=field_shapes(
            scalars=(
                "gateway",
                "gateway6",
                "interface",
                "preferred-source",
                "source",
                "source6",
                "status",
                "zone",
            ),
            integers=(
                "cost",
                "ingress-spillover-threshold",
                "priority",
                "priority6",
                "spillover-threshold",
                "transport-group",
                "volume-ratio",
                "weight",
            ),
        ),
        destination=("network", "virtual_wan_links"),
        identity="seq_num",
        inventory_order=144,
        nested_fields=("members",),
        owner="system sdwan",
    )
)

register_section(
    SectionSpec(
        path="system virtual-wan-link health-check",
        cli_overrides=field_shapes(
            scalars=(
                "detect-mode",
                "probe-packets",
                "protocol",
                "server",
                "source",
                "system-dns",
                "update-static-route",
            ),
            integers=(
                "failtime",
                "interval",
                "jitter-threshold",
                "latency-threshold",
                "packetloss-threshold",
                "probe-timeout",
                "recoverytime",
            ),
            integer_lists=("members",),
        ),
        destination=("network", "virtual_wan_links"),
        inventory_order=145,
        nested_fields=("health_checks",),
        owner="system sdwan",
    )
)

register_section(
    SectionSpec(
        path="system virtual-wan-link health-check sla",
        cli_overrides=field_shapes(
            integers=(
                "jitter-threshold",
                "latency-threshold",
                "packetloss-threshold",
            ),
        ),
        destination=("network", "virtual_wan_links"),
        identity="id",
        inventory_order=146,
        nested_fields=("health_checks", "sla"),
        parent_fields=(None, "name"),
        owner="system sdwan",
    )
)

register_section(
    SectionSpec(
        path="system virtual-wan-link service sla",
        cli_overrides=field_shapes(
            integers=("id",),
        ),
        destination=("network", "virtual_wan_links"),
        identity="health_check",
        inventory_order=147,
        nested_fields=("services", "sla"),
        parent_fields=("", "id"),
        owner="system sdwan",
    )
)

register_section(
    SectionSpec(
        path="system virtual-wan-link service",
        cli_overrides=field_shapes(
            scalars=(
                "addr-mode",
                "dst-negate",
                "hash-mode",
                "internet-service",
                "link-cost-factor",
                "load-balance",
                "mode",
                "name",
                "sla-compare-method",
                "sla-stickiness",
                "src-negate",
                "status",
                "tie-break",
                "use-shortcut-sla",
            ),
            lists=(
                "dst",
                "dst6",
                "health-check",
                "internet-service-name",
                "priority-zone",
                "src",
                "src6",
            ),
            integers=(
                "end-port",
                "end-src-port",
                "hold-down-time",
                "link-cost-threshold",
                "protocol",
                "start-port",
                "start-src-port",
            ),
            integer_lists=(
                "internet-service-app-ctrl",
                "priority-members",
            ),
        ),
        destination=("network", "virtual_wan_links"),
        identity="id",
        inventory_order=148,
        nested_fields=("services",),
        owner="system sdwan",
    )
)

register_section(
    SectionSpec(
        path="system ipam",
        cli_overrides=field_shapes(
            scalars=(
                "manage-lan-addresses",
                "manage-lan-extension-addresses",
                "manage-ssid-addresses",
                "pool-subnet",
                "server-type",
                "status",
            ),
        ),
        destination=("network", "ipam_settings"),
        identity=None,
        inventory_order=225,
        handler=extract_ipam_settings,
        order=(69, 0),
    )
)

register_section(
    SectionSpec(
        path="system ipam pools",
        cli_overrides=field_shapes(
            scalars=(
                "description",
                "subnet",
            ),
        ),
        destination=("network", "ipam_settings"),
        inventory_order=226,
        nested_fields=("pools",),
        owner="system ipam",
    )
)

register_section(
    SectionSpec(
        path="system ipam pools exclude",
        cli_overrides=field_shapes(
            scalars=("exclude-subnet",),
        ),
        destination=("network", "ipam_settings"),
        identity="id",
        inventory_order=227,
        nested_fields=("pools", "exclusions"),
        parent_fields=("", "name"),
        owner="system ipam",
    )
)

register_section(
    SectionSpec(
        path="system ipam rules",
        cli_overrides=field_shapes(
            scalars=(
                "description",
                "dhcp",
                "pool",
                "role",
            ),
            lists=(
                "device",
                "interface",
            ),
        ),
        destination=("network", "ipam_settings"),
        inventory_order=228,
        nested_fields=("rules",),
        owner="system ipam",
    )
)

register_section(
    SectionSpec(
        path="extender-controller extender",
        cli_overrides=field_shapes(
            scalars=(
                "admin",
                "authorized",
                "description",
                "device-id",
                "ext-name",
                "extension-type",
                "lan-extension",
                "login-password-change",
                "mode",
                "name",
                "override-allowaccess",
                "profile",
                "role",
                "sn",
                "wan-extension",
            ),
            integers=(
                "billing-start-day",
                "id",
                "quota-limit",
            ),
        ),
        destination=("network", "fortiextenders"),
        inventory_order=229,
        handler=extract_fortiextenders,
        order=(70, 0),
    )
)

register_section(
    SectionSpec(
        path="firewall shaper traffic-shaper",
        cli_fields=(
            "bandwidth-unit",
            "cos",
            "cos-marking-method",
            "diffserv",
            "diffservcode",
            "dscp-marking-method",
            "exceed-bandwidth",
            "exceed-cos",
            "exceed-dscp",
            "guaranteed-bandwidth",
            "maximum-bandwidth",
            "maximum-cos",
            "maximum-dscp",
            "overhead",
            "per-policy",
            "priority",
        ),
        destination=("network", "traffic_shapers"),
        inventory_order=233,
        model=FGTrafficShaper,
        merge_repeated=True,
        order=(74, 0),
    )
)
