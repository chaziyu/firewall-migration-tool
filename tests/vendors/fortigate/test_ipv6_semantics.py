from fwmigrate.vendors.fortigate.extraction.coverage import typed_source_paths
from fwmigrate.vendors.fortigate.extraction.extractor import extract_fortigate_config
from fwmigrate.vendors.fortigate.parser import parse_fortigate_config
from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter

from fwmigrate.vendors.fortigate.transform.address_families import ipv6_ip_pools, ipv6_vip_groups, ipv6_vips


def test_static6_keeps_its_native_source_fields():
    source = """config router static6
    edit 21
        set dst 2001:db8:1::/64
        set device port1
        set gateway 2001:db8::1
        set distance 7
        set sdwan-zone virtual-wan-link
        set weight 3
        set vendor-option preserve-me
    next
end
"""
    extracted = extract_fortigate_config(parse_fortigate_config(source))
    route = extracted.config.routing.static_routes[0]

    assert route.address_family == "ipv6"
    assert route.dst == "2001:db8:1::/64"
    assert route.device == "port1"
    assert route.distance == 7
    assert route.sdwan_zone == ["virtual-wan-link"]
    assert route.raw_extra["vendor-option"] == "preserve-me"
    assert "router static6" in typed_source_paths()


def test_ippool6_has_independent_namespace_and_policy_reference():
    from fwmigrate.vendors.fortigate.model.nat.ip_pool import FGIPPool
    from fwmigrate.vendors.fortigate.model.nat.ip_pool_ipv6 import FGIPv6Pool
    from fwmigrate.vendors.fortigate.model.firewall.policy import FGFirewallPolicy
    from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
    from fwmigrate.vendors.fortigate.relationships.references import (
        ReferenceKind,
        build_reference_index,
        collect_broken_references,
    )

    config = FortiGateConfig(
        nat={
            "ip_pools": [FGIPPool(name="shared"), FGIPv6Pool(name="shared", startip="2001:db8::1", nat46="enable")],
        },
        firewall={
            "firewall_policies": [FGFirewallPolicy(policy_id=1, poolname6=["shared", "missing-v6"])],
        },
    )
    index = build_reference_index(config)
    assert index.get(ReferenceKind.IP_POOL, vdom="root", name="shared") is config.nat.ip_pools[0]
    assert index.get(ReferenceKind.IP_POOL6, vdom="root", name="shared") is ipv6_ip_pools(config)[0]
    assert [(item.source_field, item.reference, item.expected_kinds) for item in collect_broken_references(config)] == [
        ("poolname6", "missing-v6", (ReferenceKind.IP_POOL6,))
    ]

def test_ippool6_extraction_preserves_unknowns_and_family():
    source = """config firewall ippool6
    edit v6-pool
        set startip 2001:db8::10
        set endip 2001:db8::20
        set nat46 enable
        set future-pool-setting keep-me
    next
end
"""
    reporter = FortiGateSourceReporter()
    analysis = reporter.analyze_source(source)
    pool = ipv6_ip_pools(analysis.extracted.config)[0]
    assert pool.startip == "2001:db8::10"
    assert pool.nat46 == "enable"
    assert pool.raw_extra["future-pool-setting"] == "keep-me"
    assert pool.address_family == "ipv6"


def test_vip6_and_vipgrp6_keep_separate_namespaces():
    from fwmigrate.vendors.fortigate.model.nat.vip import FGVIP, FGVIPGroup
    from fwmigrate.vendors.fortigate.model.nat.vip_ipv6 import FGIPv6VIP, FGIPv6VIPGroup
    from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
    from fwmigrate.vendors.fortigate.relationships.references import (
        ReferenceKind,
        build_reference_index,
        collect_broken_references,
    )

    config = FortiGateConfig(
        nat={
            "vips": [FGVIP(name="same"), FGIPv6VIP(name="same")],
            "vip_groups": [FGVIPGroup(name="group"), FGIPv6VIPGroup(name="group", members=["same", "missing-v6"])],
        },
    )
    index = build_reference_index(config)
    assert index.get(ReferenceKind.VIP, vdom="root", name="same") is config.nat.vips[0]
    assert index.get(ReferenceKind.VIP6, vdom="root", name="same") is ipv6_vips(config)[0]
    assert not tuple(index.iter_duplicates())
    assert [(item.source_field, item.reference) for item in collect_broken_references(config)] == [
        ("members", "missing-v6")
    ]

    source = """config firewall vip6
    edit same
        set extip 2001:db8::1
        set mappedip 2001:db8:1::1
        set nat64 enable
        set vendor-option preserve-me
    next
end
config firewall vipgrp6
    edit group
        set member same
    next
end
"""
    reporter = FortiGateSourceReporter()
    analysis = reporter.analyze_source(source)
    assert ipv6_vips(analysis.extracted.config)[0].extip == "2001:db8::1"
    assert ipv6_vips(analysis.extracted.config)[0].raw_extra["vendor-option"] == "preserve-me"
    assert ipv6_vip_groups(analysis.extracted.config)[0].members == ["same"]

