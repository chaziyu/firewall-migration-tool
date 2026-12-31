"""FortiGate routing section declarations."""

from fwmigrate.vendors.fortigate.extraction.routing.dynamic import (
    extract_bgp_settings,
    extract_ospf_settings,
)
from fwmigrate.vendors.fortigate.extraction.routing.filters import (
    extract_as_path_lists,
    extract_community_lists,
    extract_prefix_lists,
    extract_route_maps,
    extract_router_access_lists,
)
from fwmigrate.vendors.fortigate.extraction.routing.multicast import (
    extract_router_multicast_settings,
)
from fwmigrate.vendors.fortigate.extraction.routing.policy_route import (
    extract_policy_routes,
)
from fwmigrate.vendors.fortigate.model.routing.ospf import FGOSPFv3Settings
from fwmigrate.vendors.fortigate.model.routing.rip import FGRIPSettings
from fwmigrate.vendors.fortigate.model.routing.settings import FGRouterSettings
from fwmigrate.vendors.fortigate.model.routing.static_route import FGStaticRoute

from ..schema import SectionSpec, field_shapes, register_section

register_section(
    SectionSpec(
        path="router setting",
        cli_fields=(
            "hostname",
            "show-filter",
        ),
        destination=("routing", "router_settings"),
        identity=None,
        inventory_order=60,
        model=FGRouterSettings,
        skip_empty=True,
        mode="config",
        order=(32, 0),
    )
)

register_section(
    SectionSpec(
        path="router access-list",
        cli_overrides=field_shapes(
            scalars=("comments",),
        ),
        destination=("routing", "router_access_lists"),
        inventory_order=100,
        handler=extract_router_access_lists,
        order=(128, 0),
    )
)

register_section(
    SectionSpec(
        path="router access-list rule",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "exact-match",
                "prefix",
                "wildcard",
            ),
        ),
        destination=("routing", "router_access_lists"),
        identity="id",
        inventory_order=101,
        nested_fields=("rules",),
        parent_fields=("name",),
        owner="router access-list",
    )
)

register_section(
    SectionSpec(
        path="router static",
        cli_fields=(
            "blackhole",
            "comment",
            "device",
            "distance",
            "dst",
            "dstaddr",
            "dynamic-gateway",
            "gateway",
            "preferred-source",
            "priority",
            "sdwan-zone",
            "src",
            "status",
            "vrf",
        ),
        cli_overrides=field_shapes(
            integers=("tag",),
        ),
        destination=("routing", "static_routes"),
        identity="seq_num",
        inventory_order=126,
        filter_field="address_family",
        filter_value="ipv4",
        model=FGStaticRoute,
        merge_repeated=True,
        fixed_fields={"address_family": "ipv4"},
        order=(127, 0),
    )
)

register_section(
    SectionSpec(
        path="router static6",
        cli_fields=(
            "blackhole",
            "comment",
            "device",
            "distance",
            "dst",
            "dstaddr",
            "dynamic-gateway",
            "gateway",
            "priority",
            "sdwan-zone",
            "status",
            "vrf",
        ),
        cli_overrides=field_shapes(
            scalars=(
                "bfd",
                "link-monitor-exempt",
            ),
            integers=(
                "devindex",
                "weight",
            ),
        ),
        destination=("routing", "static_routes"),
        identity="seq_num",
        inventory_order=127,
        filter_field="address_family",
        filter_value="ipv6",
        model=FGStaticRoute,
        merge_repeated=True,
        fixed_fields={"address_family": "ipv6"},
        order=(127, 1),
    )
)

register_section(
    SectionSpec(
        path="router bgp",
        cli_overrides=field_shapes(
            scalars=(
                "Synchronization",
                "additional-path",
                "additional-path6",
                "always-compare-med",
                "bestpath-as-path-ignore",
                "bestpath-cmp-routerid",
                "bestpath-med-confed",
                "bestpath-med-missing-as-worst",
                "client-to-client-reflection",
                "confederation-identifier",
                "deterministic-med",
                "ebgp-multipath",
                "ederation-identifier",
                "enforce-first-as",
                "fast-external-failover",
                "graceful-restart",
                "ibgp-multipath",
                "log-neighbour-changes",
                "network-import-check",
                "router-id",
                "synchronization",
                "tag-resolve-mode",
            ),
            integers=(
                "as",
                "distance-external",
                "distance-internal",
                "distance-local",
                "graceful-restart-time",
                "graceful-stalepath-time",
                "graceful-update-delay",
                "holdtime-timer",
                "keepalive-timer",
                "scan-time",
            ),
        ),
        destination=("routing", "bgp_settings"),
        identity=None,
        inventory_order=194,
        handler=extract_bgp_settings,
        order=(59, 0),
    )
)

register_section(
    SectionSpec(
        path="router bgp neighbor",
        cli_overrides=field_shapes(
            scalars=(
                "activate",
                "activate6",
                "additional-path",
                "additional-path6",
                "as-override",
                "attribute-unchanged",
                "bfd",
                "capability-default-originate",
                "capability-default-originate6",
                "capability-graceful-restart",
                "capability-graceful-restart6",
                "description",
                "distribute-list-in",
                "distribute-list-out",
                "ebgp-enforce-multihop",
                "filter-list-in",
                "filter-list-out",
                "interface",
                "ip",
                "neighbor-group",
                "next-hop-self",
                "next-hop-self6",
                "passive",
                "prefix-list-in",
                "prefix-list-in6",
                "prefix-list-out",
                "prefix-list-out6",
                "remove-private-as",
                "remove-private-as6",
                "route-map-in",
                "route-map-in6",
                "route-map-out",
                "route-map-out6",
                "route-reflector-client",
                "route-reflector-client6",
                "shutdown",
                "soft-reconfiguration",
                "soft-reconfiguration6",
                "update-source",
            ),
            integers=(
                "advertisement-interval",
                "allowas-in",
                "allowas-in6",
                "connect-timer",
                "default-originate-routemap",
                "ebgp-multihop-ttl",
                "holdtime-timer",
                "keep-alive-timer",
                "local-as",
                "maximum-prefix",
                "maximum-prefix6",
                "remote-as",
                "weight",
            ),
        ),
        destination=("routing", "bgp_settings"),
        identity="ip",
        inventory_order=195,
        nested_fields=("neighbors",),
        owner="router bgp",
    )
)

register_section(
    SectionSpec(
        path="router bgp neighbor-group",
        cli_overrides=field_shapes(
            scalars=(
                "activate",
                "activate6",
                "additional-path",
                "additional-path6",
                "as-override",
                "attribute-unchanged",
                "bfd",
                "capability-default-originate",
                "capability-default-originate6",
                "capability-graceful-restart",
                "capability-graceful-restart6",
                "description",
                "distribute-list-in",
                "distribute-list-out",
                "ebgp-enforce-multihop",
                "filter-list-in",
                "filter-list-out",
                "interface",
                "ip",
                "neighbor-group",
                "next-hop-self",
                "next-hop-self6",
                "passive",
                "prefix-list-in",
                "prefix-list-in6",
                "prefix-list-out",
                "prefix-list-out6",
                "remove-private-as",
                "remove-private-as6",
                "route-map-in",
                "route-map-in6",
                "route-map-out",
                "route-map-out6",
                "route-reflector-client",
                "route-reflector-client6",
                "shutdown",
                "soft-reconfiguration",
                "soft-reconfiguration6",
                "update-source",
            ),
            integers=(
                "advertisement-interval",
                "allowas-in",
                "allowas-in6",
                "connect-timer",
                "default-originate-routemap",
                "ebgp-multihop-ttl",
                "holdtime-timer",
                "keep-alive-timer",
                "local-as",
                "maximum-prefix",
                "maximum-prefix6",
                "remote-as",
                "weight",
            ),
        ),
        destination=("routing", "bgp_settings"),
        identity="ip",
        inventory_order=196,
        nested_fields=("neighbor_groups",),
        owner="router bgp",
    )
)

register_section(
    SectionSpec(
        path="router bgp network",
        cli_overrides=field_shapes(
            scalars=(
                "backdoor",
                "network-import-check",
                "prefix",
                "prefix6",
                "route-map",
            ),
        ),
        destination=("routing", "bgp_settings"),
        identity="id",
        inventory_order=197,
        nested_fields=("networks",),
        owner="router bgp",
    )
)

register_section(
    SectionSpec(
        path="router bgp network6",
        cli_overrides=field_shapes(
            scalars=(
                "backdoor",
                "network-import-check",
                "prefix",
                "prefix6",
                "route-map",
            ),
        ),
        destination=("routing", "bgp_settings"),
        identity="id",
        inventory_order=198,
        nested_fields=("networks6",),
        owner="router bgp",
    )
)

register_section(
    SectionSpec(
        path="router bgp redistribute",
        cli_overrides=field_shapes(
            scalars=(
                "route-map",
                "status",
            ),
        ),
        destination=("routing", "bgp_settings"),
        inventory_order=199,
        nested_fields=("redistribute",),
        owner="router bgp",
    )
)

register_section(
    SectionSpec(
        path="router bgp redistribute6",
        cli_overrides=field_shapes(
            scalars=(
                "route-map",
                "status",
            ),
        ),
        destination=("routing", "bgp_settings"),
        inventory_order=200,
        nested_fields=("redistribute6",),
        owner="router bgp",
    )
)

register_section(
    SectionSpec(
        path="router ospf",
        cli_overrides=field_shapes(
            scalars=(
                "abr-type",
                "bfd",
                "default-information-metric-type",
                "default-information-originate",
                "default-information-route-map",
                "log-neighbour-changes",
                "restart-mode",
                "rfc1583-compatible",
                "router-id",
            ),
            integers=(
                "auto-cost-ref-bandwidth",
                "default-information-metric",
                "distance",
                "distance-external",
                "distance-inter-area",
                "distance-intra-area",
            ),
        ),
        destination=("routing", "ospf_settings"),
        identity=None,
        inventory_order=201,
        handler=extract_ospf_settings,
        order=(60, 0),
    )
)

register_section(
    SectionSpec(
        path="router ospf area",
        cli_overrides=field_shapes(
            scalars=(
                "authentication",
                "nssa-default-information-originate",
                "nssa-translator-role",
                "shortcut",
                "type",
            ),
            integers=("default-cost",),
        ),
        destination=("routing", "ospf_settings"),
        identity="id",
        inventory_order=202,
        nested_fields=("areas",),
        owner="router ospf",
    )
)

register_section(
    SectionSpec(
        path="router ospf ospf-interface",
        cli_overrides=field_shapes(
            scalars=(
                "authentication",
                "bfd",
                "interface",
                "ip",
                "mtu-ignore",
                "network-type",
                "status",
            ),
            integers=(
                "cost",
                "dead-interval",
                "hello-interval",
                "mtu",
                "priority",
                "retransmit-interval",
                "transmit-delay",
            ),
        ),
        destination=("routing", "ospf_settings"),
        inventory_order=203,
        nested_fields=("ospf_interfaces",),
        owner="router ospf",
    )
)

register_section(
    SectionSpec(
        path="router ospf network",
        cli_overrides=field_shapes(
            scalars=(
                "area",
                "comments",
                "prefix",
            ),
        ),
        destination=("routing", "ospf_settings"),
        identity="id",
        inventory_order=204,
        nested_fields=("networks",),
        owner="router ospf",
    )
)

register_section(
    SectionSpec(
        path="router ospf redistribute",
        cli_overrides=field_shapes(
            scalars=(
                "metric-type",
                "routemap",
                "status",
            ),
            integers=(
                "metric",
                "tag",
            ),
        ),
        destination=("routing", "ospf_settings"),
        inventory_order=205,
        nested_fields=("redistribute",),
        owner="router ospf",
    )
)

register_section(
    SectionSpec(
        path="router ospf6",
        cli_fields=(
            "abr-type",
            "auto-cost-ref-bandwidth",
            "bfd",
            "default-information-metric",
            "default-information-metric-type",
            "default-information-originate",
            "default-information-route-map",
            "log-neighbour-changes",
            "router-id",
        ),
        destination=("routing", "ospf_ipv6_settings"),
        identity=None,
        inventory_order=206,
        model=FGOSPFv3Settings,
        skip_empty=True,
        mode="config",
        order=(61, 0),
    )
)

register_section(
    SectionSpec(
        path="router rip",
        cli_fields=(
            "default-information-originate",
            "default-metric",
            "garbage-timer",
            "max-out-metric",
            "recv-buffer-size",
            "timeout-timer",
            "update-timer",
            "version",
        ),
        destination=("routing", "rip_settings"),
        identity=None,
        inventory_order=207,
        model=FGRIPSettings,
        skip_empty=True,
        mode="config",
        order=(62, 0),
    )
)

register_section(
    SectionSpec(
        path="router policy",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "comments",
                "dst-negate",
                "gateway",
                "input-device-negate",
                "output-device",
                "src-negate",
                "status",
            ),
            lists=(
                "dst",
                "dstaddr",
                "input-device",
                "internet-service-custom",
                "internet-service-id",
                "src",
                "srcaddr",
            ),
            integers=(
                "end-port",
                "end-source-port",
                "protocol",
                "start-port",
                "start-source-port",
                "tos",
                "tos-mask",
            ),
        ),
        destination=("routing", "policy_routes"),
        identity="seq_num",
        inventory_order=208,
        filter_field="address_family",
        filter_value="ipv4",
        handler=extract_policy_routes,
        order=(63, 0),
        invocations=(("router policy", "ipv4"), ("router policy6", "ipv6")),
    )
)

register_section(
    SectionSpec(
        path="router policy6",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "comments",
                "dst-negate",
                "gateway",
                "input-device-negate",
                "output-device",
                "src-negate",
                "status",
            ),
            lists=(
                "dst",
                "dstaddr",
                "input-device",
                "internet-service-custom",
                "internet-service-id",
                "src",
                "srcaddr",
            ),
            integers=(
                "end-port",
                "end-source-port",
                "protocol",
                "start-port",
                "start-source-port",
                "tos",
                "tos-mask",
            ),
        ),
        destination=("routing", "policy_routes"),
        identity="seq_num",
        inventory_order=209,
        filter_field="address_family",
        filter_value="ipv6",
        owner="router policy",
    )
)

register_section(
    SectionSpec(
        path="router prefix-list",
        cli_overrides=field_shapes(
            scalars=("comments",),
        ),
        destination=("routing", "prefix_lists"),
        inventory_order=210,
        filter_field="address_family",
        filter_value="ipv4",
        handler=extract_prefix_lists,
        order=(64, 0),
        invocations=(("router prefix-list", "ipv4"), ("router prefix-list6", "ipv6")),
    )
)

register_section(
    SectionSpec(
        path="router prefix-list rule",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "prefix",
                "prefix6",
            ),
            integers=(
                "flags",
                "ge",
                "le",
            ),
        ),
        destination=("routing", "prefix_lists"),
        identity="id",
        inventory_order=211,
        nested_fields=("rules",),
        parent_fields=("name",),
        filter_field="address_family",
        filter_value="ipv4",
        owner="router prefix-list",
    )
)

register_section(
    SectionSpec(
        path="router prefix-list6",
        cli_overrides=field_shapes(
            scalars=("comments",),
        ),
        destination=("routing", "prefix_lists"),
        inventory_order=212,
        filter_field="address_family",
        filter_value="ipv6",
        owner="router prefix-list",
    )
)

register_section(
    SectionSpec(
        path="router prefix-list6 rule",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "prefix",
                "prefix6",
            ),
            integers=(
                "flags",
                "ge",
                "le",
            ),
        ),
        destination=("routing", "prefix_lists"),
        identity="id",
        inventory_order=213,
        nested_fields=("rules",),
        parent_fields=("name",),
        filter_field="address_family",
        filter_value="ipv6",
        owner="router prefix-list",
    )
)

register_section(
    SectionSpec(
        path="router route-map",
        cli_overrides=field_shapes(
            scalars=("comments",),
        ),
        destination=("routing", "route_maps"),
        inventory_order=214,
        handler=extract_route_maps,
        order=(65, 0),
    )
)

register_section(
    SectionSpec(
        path="router route-map rule",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "match-as-path",
                "match-community",
                "match-community-exact",
                "match-interface",
                "match-ip-address",
                "match-ip-nexthop",
                "match-ip6-address",
                "match-ip6-nexthop",
                "match-origin",
                "match-route-type",
                "set-Originator-id",
                "set-aggregator-as",
                "set-aggregator-ip",
                "set-aspath",
                "set-aspath-action",
                "set-atomic-aggregate",
                "set-community",
                "set-community-additive",
                "set-community-delete",
                "set-dampening-max-suppress",
                "set-extcommunity-rt",
                "set-extcommunity-soo",
                "set-ip-nexthop",
                "set-ip6-nexthop",
                "set-ip6-nexthop-local",
                "set-metric-type",
                "set-origin",
                "set-originator-id",
                "set-route-tag",
            ),
            integers=(
                "match-metric",
                "match-tag",
                "match-vrf",
                "set-local-preference",
                "set-metric",
                "set-origin-as",
                "set-tag",
                "set-weight",
            ),
        ),
        destination=("routing", "route_maps"),
        identity="id",
        inventory_order=215,
        nested_fields=("rules",),
        parent_fields=("name",),
        owner="router route-map",
    )
)

register_section(
    SectionSpec(
        path="router aspath-list",
        cli_overrides=field_shapes(
            scalars=("name",),
        ),
        destination=("routing", "as_path_lists"),
        inventory_order=216,
        handler=extract_as_path_lists,
        order=(66, 0),
    )
)

register_section(
    SectionSpec(
        path="router aspath-list rule",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "regexp",
            ),
        ),
        destination=("routing", "as_path_lists"),
        identity="id",
        inventory_order=217,
        nested_fields=("rules",),
        parent_fields=("name",),
        owner="router aspath-list",
    )
)

register_section(
    SectionSpec(
        path="router community-list",
        cli_overrides=field_shapes(
            scalars=(
                "name",
                "type",
            ),
        ),
        destination=("routing", "community_lists"),
        inventory_order=218,
        handler=extract_community_lists,
        order=(67, 0),
    )
)

register_section(
    SectionSpec(
        path="router community-list rule",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "match",
                "regexp",
            ),
        ),
        destination=("routing", "community_lists"),
        identity="id",
        inventory_order=219,
        nested_fields=("rules",),
        parent_fields=("name",),
        owner="router community-list",
    )
)

register_section(
    SectionSpec(
        path="router multicast",
        cli_overrides=field_shapes(
            scalars=("multicast-routing",),
            integers=(
                "route-limit",
                "route-threshold",
            ),
        ),
        destination=("routing", "router_multicast"),
        identity=None,
        inventory_order=220,
        handler=extract_router_multicast_settings,
        order=(68, 0),
    )
)

register_section(
    SectionSpec(
        path="router multicast interface",
        cli_overrides=field_shapes(
            scalars=(
                "multicast-flow",
                "passive",
                "pim-mode",
                "rpf-nbr-fail-back",
                "static-group",
            ),
            integers=(
                "dr-priority",
                "hello-holdtime",
                "hello-interval",
                "igmp-version",
                "ttl-threshold",
            ),
        ),
        destination=("routing", "router_multicast"),
        inventory_order=224,
        nested_fields=("interfaces",),
        owner="router multicast",
    )
)
