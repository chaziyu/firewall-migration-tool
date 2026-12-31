"""FortiGate nat section declarations."""

from fwmigrate.vendors.fortigate.extraction.nat.vip import extract_vips
from fwmigrate.vendors.fortigate.model.nat.central_snat import FGCentralSNAT
from fwmigrate.vendors.fortigate.model.nat.ip_pool import FGIPPool
from fwmigrate.vendors.fortigate.model.nat.ip_pool_ipv6 import FGIPv6Pool
from fwmigrate.vendors.fortigate.model.nat.vip import FGLDBMonitor

from ..schema import SectionSpec, field_shapes, register_section

register_section(
    SectionSpec(
        path="firewall central-snat-map",
        cli_fields=(
            "comments",
            "dst-addr",
            "dst-addr6",
            "dst-port",
            "dstintf",
            "nat",
            "nat-ippool",
            "nat-ippool6",
            "nat-port",
            "nat46",
            "nat64",
            "orig-addr",
            "orig-addr6",
            "orig-port",
            "port-preserve",
            "protocol",
            "srcintf",
            "status",
            "type",
            "uuid",
        ),
        destination=("nat", "central_snat_rules"),
        identity="policy_id",
        inventory_order=6,
        model=FGCentralSNAT,
        merge_repeated=True,
        order=(7, 0),
    )
)

register_section(
    SectionSpec(
        path="firewall ippool",
        cli_fields=(
            "add-nat64-route",
            "arp-intf",
            "arp-reply",
            "associated-interface",
            "comments",
            "endip",
            "endport",
            "exclude-ip",
            "nat64",
            "permit-any-host",
            "source-endip",
            "source-startip",
            "startip",
            "startport",
            "type",
        ),
        cli_overrides=field_shapes(
            integers=(
                "block-size",
                "port-per-user",
            ),
        ),
        destination=("nat", "ip_pools"),
        inventory_order=84,
        filter_field="address_family",
        filter_value="ipv4",
        model=FGIPPool,
        order=(6, 0),
    )
)

register_section(
    SectionSpec(
        path="firewall ippool6",
        cli_fields=(
            "add-nat46-route",
            "comments",
            "endip",
            "nat46",
            "startip",
        ),
        destination=("nat", "ip_pools"),
        inventory_order=85,
        filter_field="address_family",
        filter_value="ipv6",
        model=FGIPv6Pool,
        order=(6, 1),
    )
)

register_section(
    SectionSpec(
        path="firewall vip",
        cli_overrides=field_shapes(
            scalars=(
                "arp-reply",
                "comment",
                "extintf",
                "extip",
                "extport",
                "ldb-method",
                "mapped-addr",
                "mappedport",
                "nat-source-vip",
                "portforward",
                "portmapping-type",
                "protocol",
                "server-type",
                "status",
                "type",
                "uuid",
            ),
            lists=(
                "extaddr",
                "mappedip",
                "monitor",
                "service",
            ),
        ),
        destination=("nat", "vips"),
        inventory_order=86,
        filter_field="address_family",
        filter_value="ipv4",
        handler=extract_vips,
        order=(8, 0),
    )
)

register_section(
    SectionSpec(
        path="firewall vip6",
        cli_overrides=field_shapes(
            scalars=(
                "add-nat64-route",
                "comment",
                "embedded-ipv4-address",
                "extip",
                "extport",
                "http-cookie-domain",
                "http-cookie-domain-from-host",
                "http-cookie-path",
                "http-cookie-share",
                "http-ip-header",
                "http-ip-header-name",
                "http-multiplex",
                "http-redirect",
                "https-cookie-secure",
                "ipv4-mappedip",
                "ipv4-mappedport",
                "ldb-method",
                "mappedip",
                "mappedport",
                "nat-source-vip",
                "nat64",
                "nat66",
                "ndp-reply",
                "outlook-web-access",
                "persistence",
                "portforward",
                "protocol",
            ),
            lists=("monitor",),
            integers=(
                "color",
                "http-cookie-age",
                "http-cookie-generation",
                "id",
                "max-embryonic-connections",
            ),
        ),
        destination=("nat", "vips"),
        inventory_order=87,
        filter_field="address_family",
        filter_value="ipv6",
        owner="firewall vip",
    )
)

register_section(
    SectionSpec(
        path="firewall vip realservers",
        cli_overrides=field_shapes(
            scalars=(
                "address",
                "ip",
                "status",
            ),
            lists=("monitor",),
            integers=(
                "port",
                "weight",
            ),
        ),
        destination=("nat", "vips"),
        identity="id",
        inventory_order=88,
        nested_fields=("realservers",),
        parent_fields=("name",),
        filter_field="address_family",
        filter_value="ipv4",
        owner="firewall vip",
    )
)

register_section(
    SectionSpec(
        path="firewall vipgrp",
        cli_overrides=field_shapes(
            scalars=(
                "comments",
                "interface",
                "uuid",
            ),
            lists=("member",),
        ),
        destination=("nat", "vip_groups"),
        inventory_order=89,
        filter_field="address_family",
        filter_value="ipv4",
        owner="firewall vip",
    )
)

register_section(
    SectionSpec(
        path="firewall vipgrp6",
        cli_overrides=field_shapes(
            scalars=(
                "comments",
                "uuid",
            ),
            lists=("member",),
            integers=("color",),
        ),
        destination=("nat", "vip_groups"),
        inventory_order=90,
        filter_field="address_family",
        filter_value="ipv6",
        owner="firewall vip",
    )
)

register_section(
    SectionSpec(
        path="firewall ldb-monitor",
        cli_fields=(
            "dns-match-ip",
            "dns-protocol",
            "dns-request-domain",
            "http-get",
            "http-match",
            "http-max-redirects",
            "interval",
            "port",
            "retry",
            "src-ip",
            "timeout",
            "type",
        ),
        destination=("nat", "ldb_monitors"),
        inventory_order=234,
        model=FGLDBMonitor,
        merge_repeated=True,
        order=(75, 0),
    )
)
