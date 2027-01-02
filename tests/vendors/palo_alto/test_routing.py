from tests.support.analysis import read_fixture

from fwmigrate.vendors.palo_alto.model.routing.virtual_router import PANVirtualRouter
from tests.support.palo_alto_semantics import build_semantic_test_view
from fwmigrate.vendors.palo_alto.source_builder import build_panos_config


def test_virtual_logical_and_dynamic_routing_are_extracted_from_source():
    config = build_panos_config(read_fixture("palo_alto/dynamic_routing.xml"))
    routers = {item.name: item for item in config.routing.virtual_routers}

    assert routers["vr-a"].bgp.router_id == "10.0.0.1"
    assert routers["vr-a"].bgp.peer_groups[0].peers[0].peer_as == "65002"
    assert routers["vr-a"].ospf.areas[0].interfaces[0].metric == "10"
    assert routers["vr-a"].rip.interfaces[0].name == "ethernet1/4"
    assert routers["vr-b"].bgp.enable is None
    assert config.routing.logical_routers[0].vrfs[0].routing_protocol["bgp"]["router-id"] == "10.255.0.1"

    integrated = build_panos_config(read_fixture("palo_alto/integrated_firewall.xml"))
    assert integrated.routing.virtual_routers[0].static_routes[0].destination == "0.0.0.0/0"


def test_routing_contract_preserves_explicit_state_scope_inventory_and_redaction(assert_source_contract):
    secret = "routing-secret-value"
    config = build_panos_config(
        f"""<config><devices><entry name='fw'><network><virtual-router>
          <entry name='explicit'><interface><member>ethernet1/1</member></interface><protocol><bgp><enable>no</enable><peer-group><entry name='group'><peer><entry name='peer'><peer-as>65002</peer-as><future-nested>keep-nested</future-nested><future-password>{secret}</future-password></entry></peer></entry></peer-group></bgp></protocol><future-field>keep</future-field></entry>
          <entry name='missing'/>
        </virtual-router></network></entry></devices></config>"""
    )
    explicit, missing = config.routing.virtual_routers
    peer = explicit.bgp.peer_groups[0].peers[0]

    assert isinstance(explicit, PANVirtualRouter)
    assert explicit.interfaces == ["ethernet1/1"]
    assert explicit.bgp.enable == "no"
    assert missing.interfaces is None
    assert missing.bgp is None
    assert explicit.raw_extra["future-field"] == "keep"
    assert peer.raw_extra["future-nested"] == "keep-nested"
    assert "future-nested" not in explicit.bgp.raw_extra
    assert explicit.scope.kind == "device"
    assert_source_contract(explicit, config)
    assert secret not in str(config.model_dump())


def test_bgp_policy_prefixes_and_redistribution_filters_are_typed_in_source_order():
    config = build_panos_config("""<config><shared><network><virtual-router><entry name='vr'>
      <protocol><bgp><policy>
        <import><rules>
          <entry name='import-first'><enable>no</enable><used-by><member>peer-a</member><member>peer-b</member></used-by>
            <match><address-prefix><entry name='192.0.2.0/24'><exact>yes</exact><future-prefix>retain-prefix</future-prefix></entry></address-prefix>
              <route-table><member>unicast</member></route-table><future-match>retain-match</future-match></match>
            <action>allow</action><future-rule>retain-rule</future-rule></entry>
          <entry name='import-second'><action>deny</action></entry>
        </rules></import>
        <export><rules/></export>
      </policy></bgp><redist-profile><entry name='redist'><filter><type><member>connect</member></type><interface><member>ethernet1/1</member></interface><destination><member>198.51.100.0/24</member></destination><future-filter>retain-filter</future-filter></filter><priority>10</priority><action>redist</action></entry></redist-profile></protocol>
    </entry></virtual-router></network></shared></config>""")
    router = config.routing.virtual_routers[0]
    first, second = router.bgp.import_rules

    assert [item.name for item in router.bgp.import_rules] == ["import-first", "import-second"]
    assert first.enable == "no" and first.peers == ["peer-a", "peer-b"]
    assert first.prefix_matches[0].prefix == "192.0.2.0/24"
    assert first.prefix_matches[0].exact == "yes"
    assert first.prefix_matches[0].raw_extra["future-prefix"] == "retain-prefix"
    assert first.route_table == ["unicast"] and first.action == "allow"
    assert first.raw_extra["match"]["future-match"] == "retain-match"
    assert first.raw_extra["future-rule"] == "retain-rule"
    assert second.prefix_matches is None and second.peers is None
    assert router.bgp.export_rules == [] and "export_rules" in router.bgp.explicit_fields
    profile = router.redistribution_profiles[0]
    assert profile.name == "redist" and profile.priority == "10" and profile.action == "redist"
    assert profile.filter_type == ["connect"]
    assert profile.interfaces == ["ethernet1/1"]
    assert profile.destinations == ["198.51.100.0/24"]
    assert profile.raw_extra["filter"]["future-filter"] == "retain-filter"


def test_ospf_ranges_defaults_and_export_rules_preserve_state_for_ospf_and_ospfv3():
    config = build_panos_config("""<config><devices><entry name='fw'><network><virtual-router>
      <entry name='vr'><protocol>
        <ospf><reject-default-route>yes</reject-default-route><allow-redist-default-route>no</allow-redist-default-route>
          <area><entry name='0.0.0.0'><range>
            <entry name='10.0.0.0/8'><advertise>yes</advertise></entry>
            <entry name='172.16.0.0/12'><advertise>no</advertise></entry>
          </range><future-area>retain</future-area></entry></area>
          <export-rules><entry name='static-export'><new-path-type><member>ext-1</member><member>ext-2</member></new-path-type><future-rule>retain</future-rule></entry></export-rules>
          <future-ospf>retain</future-ospf>
        </ospf>
        <ospfv3><area><entry name='0.0.0.1'><range/></entry></area><export-rules/></ospfv3>
      </protocol></entry></virtual-router></network></entry></devices></config>""")
    ospf, ospfv3 = config.routing.virtual_routers[0].ospf, config.routing.virtual_routers[0].ospfv3

    assert [(item.prefix, item.advertise) for item in ospf.areas[0].ranges] == [
        ("10.0.0.0/8", "yes"), ("172.16.0.0/12", "no")]
    assert ospf.reject_default_route == "yes" and ospf.allow_redist_default_route == "no"
    assert {"reject_default_route", "allow_redist_default_route"} <= ospf.explicit_fields
    assert [(item.name, item.new_path_type) for item in ospf.export_rules] == [("static-export", ["ext-1", "ext-2"])]
    assert ospf.raw_extra["future-ospf"] == "retain"
    assert ospf.areas[0].raw_extra["future-area"] == "retain"
    assert ospf.export_rules[0].raw_extra["future-rule"] == "retain"
    assert ospfv3.areas[0].ranges == [] and "ranges" in ospfv3.areas[0].explicit_fields
    assert ospfv3.export_rules == []
    absent = build_panos_config("""<config><shared><network><virtual-router><entry name='vr'>
      <protocol><ospf><area><entry name='0.0.0.0'/></area></ospf></protocol>
    </entry></virtual-router></network></shared></config>""").routing.virtual_routers[0].ospf
    assert absent.areas[0].ranges is None and absent.export_rules is None


def test_router_kind_route_fields_and_missing_values_are_source_faithful():
    config = build_panos_config("""<config><shared><network>
      <virtual-router><entry name='vr-main'><routing-table><ip><static-route>
        <entry name='default'><destination>0.0.0.0/0</destination><nexthop><ip-address>192.0.2.1</ip-address></nexthop><interface>ethernet1/1</interface><metric>10</metric></entry>
      </static-route></ip></routing-table></entry></virtual-router>
      <logical-router><entry name='lr-main'><vrf><entry name='production'><routing-table><ip><static-route>
        <entry name='branch'><destination>10.0.0.0/8</destination><nexthop><discard/></nexthop><path-monitor><enable>yes</enable><monitor-destinations><entry name='probe'><destination>192.0.2.2</destination></entry></monitor-destinations></path-monitor><future-route-leaf>keep</future-route-leaf></entry>
      </static-route></ip></routing-table></entry></vrf></entry></logical-router>
    </network></shared></config>""")

    virtual_router = config.routing.virtual_routers[0]
    logical_router = config.routing.logical_routers[0]
    vr_route = virtual_router.static_routes[0]
    lr_route = logical_router.vrfs[0].static_routes[0]
    assert virtual_router.name == "vr-main" and logical_router.name == "lr-main"
    assert vr_route.name == "default" and vr_route.address_family == "ipv4"
    assert (vr_route.destination, vr_route.nexthop_type, vr_route.nexthop_ip_address, vr_route.interface, vr_route.metric) == (
        "0.0.0.0/0", "ip-address", "192.0.2.1", "ethernet1/1", "10"
    )
    assert lr_route.name == "branch" and logical_router.vrfs[0].name == "production"
    assert (lr_route.address_family, lr_route.destination, lr_route.nexthop_type) == ("ipv4", "10.0.0.0/8", "discard")
    assert (lr_route.interface, lr_route.metric, lr_route.path_monitor.targets[0].destination) == (None, None, "192.0.2.2")
    assert lr_route.raw_extra["future-route-leaf"] == "keep"
    assert vr_route.metric is not None and vr_route.path_monitor is None
    assert (vr_route.router_type, vr_route.router_name, vr_route.vrf_name) == ("virtual-router", "vr-main", None)
    assert (lr_route.router_type, lr_route.router_name, lr_route.vrf_name) == ("logical-router", "lr-main", "production")
    assert "static_routes" not in type(config).model_fields
    assert [route.name for route in build_semantic_test_view(config).static_routes] == ["default", "branch"]


def test_ipv6_static_routes_are_typed_with_inventory_order_and_without_duplicate_raw_routing_table():
    config = build_panos_config("""<config><shared><network>
      <virtual-router><entry name='vr-main'><routing-table>
        <ip><static-route><entry name='v4-route'><destination>192.0.2.0/24</destination></entry></static-route></ip>
        <ipv6><static-route><entry name='v6-route'><destination>2001:db8::/32</destination><nexthop><ip-address>2001:db8::1</ip-address></nexthop></entry></static-route></ipv6>
      </routing-table></entry></virtual-router>
      <logical-router><entry name='lr-main'><vrf><entry name='blue'><routing-table><ipv6><static-route>
        <entry name='lr-v6'><destination>2001:db8:1::/48</destination><nexthop><discard/></nexthop></entry>
      </static-route></ipv6></routing-table></entry></vrf></entry></logical-router>
    </network></shared></config>""")

    vr = config.routing.virtual_routers[0]
    lr = config.routing.logical_routers[0]
    assert [(route.name, route.address_family) for route in vr.static_routes] == [
        ("v4-route", "ipv4"), ("v6-route", "ipv6")
    ]
    assert lr.vrfs[0].static_routes[0].address_family == "ipv6"
    assert vr.static_routes[1].nexthop_ip_address == "2001:db8::1"
    assert "routing-table" not in vr.raw_extra

    inventory_order = {record.name: record.source_order for record in config.source_inventory}
    assert vr.static_routes[0].source_order == inventory_order["v4-route"]
    assert vr.static_routes[1].source_order == inventory_order["v6-route"]
    assert lr.vrfs[0].static_routes[0].source_order == inventory_order["lr-v6"]
    assert [route.name for route in build_semantic_test_view(config).static_routes] == ["v4-route", "v6-route", "lr-v6"]


def test_bgp_redistribution_rules_and_profile_filters_preserve_nested_source():
    config = build_panos_config("""<config><devices><entry name='fw'><network><virtual-router><entry name='vr'>
      <protocol><bgp><redist-rules>
        <entry name='static'><route-map><match><interface>ethernet1/1</interface></match></route-map></entry>
        <entry name='connected'><metric>20</metric><address-family><ipv4><unicast><enable>yes</enable></unicast></ipv4></address-family></entry>
      </redist-rules></bgp></protocol>
      <redist-profile><entry name='profile-a'><priority>1</priority><action> redist </action><filter><routing-table><unicast><match><entry name='path'><community><member>65100:1</member></community></entry></match></unicast></routing-table></filter></entry></redist-profile>
    </entry></virtual-router></network></entry></devices></config>""")

    router = config.routing.virtual_routers[0]
    assert router.bgp.redistribution_rules == ["static", "connected"]
    rules = router.bgp.raw_extra["redist-rules"]["entry"]
    assert [item["@attributes"]["name"] for item in rules] == ["static", "connected"]
    assert rules[0]["route-map"]["match"]["interface"] == "ethernet1/1"
    assert rules[1]["address-family"]["ipv4"]["unicast"]["enable"] == "yes"
    filter_source = router.redistribution_profiles[0].raw_extra["filter"]
    assert filter_source["routing-table"]["unicast"]["match"]["entry"]["@attributes"]["name"] == "path"
    assert "redistribution_rules" in router.bgp.explicit_fields
    assert "filter" not in router.redistribution_profiles[0].explicit_fields


def test_sdwan_xml_reaches_typed_profiles_and_rules():
    config = build_panos_config("""<config><shared><network><sdwan>
      <interface-profile><entry name='wan-primary'><link-tag>primary</link-tag><link-type>ethernet</link-type></entry></interface-profile>
      <rules><entry name='prefer-primary'><from><member>trust</member></from><to><member>untrust</member></to>
        <path-quality-profile>quality-primary</path-quality-profile><description>keep rule</description>
      </entry></rules>
    </sdwan></network></shared></config>""")

    profile = config.network.sdwan_interface_profiles[0]
    rule = config.network.sdwan_rules[0]
    assert profile.name == "wan-primary"
    assert profile.link_tag == "primary"
    assert profile.link_type == "ethernet"
    assert rule.name == "prefer-primary"
    assert {"from_zones", "to_zones"} <= rule.explicit_fields
    assert rule.path_quality_profile == "quality-primary"


def test_sdwan_links_and_interface_bindings_reach_existing_typed_models():
    source = """<config><shared><network><sdwan>
      <traffic-distribution-profile><entry name='balanced'><distribution-mode>weighted</distribution-mode><link><entry><link-tag>primary</link-tag><weight>80</weight></entry><entry><link-tag>backup</link-tag><weight>20</weight><future-link-field>retain-me</future-link-field></entry></link></entry></traffic-distribution-profile>
    </sdwan></network></shared><devices><entry name='fw'><network><interface><ethernet><entry name='ethernet1/1'><layer3><sdwan-link-settings><enable>yes</enable><ipv6-enable>no</ipv6-enable><sdwan-interface-profile>wan-primary</sdwan-interface-profile><upstream-nat><enable>yes</enable></upstream-nat></sdwan-link-settings><units><entry name='ethernet1/1.10'><sdwan-link-settings><enable>yes</enable><ipv6-enable>yes</ipv6-enable><sdwan-interface-profile>wan-sub</sdwan-interface-profile><upstream-nat>no</upstream-nat></sdwan-link-settings></entry></units></layer3></entry></ethernet></interface></network></entry></devices></config>"""
    config = build_panos_config(source)

    profile = config.network.sdwan_traffic_distribution_profiles[0]
    interface = config.network.interfaces[0]
    unit = config.network.interface_units[0]
    assert profile.distribution_mode == "weighted"
    assert [(link.link_tag, link.weight) for link in profile.links] == [("primary", "80"), ("backup", "20")]
    assert profile.links[1].raw_extra["future-link-field"] == "retain-me"
    assert (interface.sdwan_enabled, interface.ipv6_sdwan_enabled, interface.sdwan_interface_profile, interface.upstream_nat) == ("yes", "no", "wan-primary", "yes")
    assert (unit.sdwan_enabled, unit.ipv6_sdwan_enabled, unit.sdwan_interface_profile, unit.upstream_nat) == ("yes", "yes", "wan-sub", "no")


def test_sdwan_missing_and_empty_links_preserve_source_presence():
    config = build_panos_config("""<config><shared><network><sdwan>
      <traffic-distribution-profile><entry name='missing'/><entry name='empty'><link/></entry>
    </traffic-distribution-profile>
    </sdwan></network></shared></config>""")

    missing, empty = config.network.sdwan_traffic_distribution_profiles
    assert missing.links is None
    assert "links" not in missing.explicit_fields
    assert empty.links == []
    assert "links" in empty.explicit_fields


def test_sdwan_unknown_source_is_retained_separately():
    config = build_panos_config("<config><shared><network><sdwan><rules><entry name='r'><future-setting>retain-me</future-setting></entry></rules></sdwan></network></shared></config>")
    assert config.network.sdwan_rules[0].raw_extra["future-setting"] == "retain-me"
