from pathlib import Path

from fwmigrate.vendors.palo_alto.model import PANVirtualRouter
from fwmigrate.vendors.palo_alto.source_builder import build_panos_config


FIXTURES = Path(__file__).parents[2] / "fixtures" / "palo_alto"


def test_virtual_logical_and_dynamic_routing_are_extracted_from_source():
    config = build_panos_config((FIXTURES / "dynamic_routing.xml").read_text())
    routers = {item.name: item for item in config.virtual_routers}

    assert routers["vr-a"].bgp.router_id == "10.0.0.1"
    assert routers["vr-a"].bgp.peer_groups[0].peers[0].peer_as == "65002"
    assert routers["vr-a"].ospf.areas[0].interfaces[0].metric == "10"
    assert routers["vr-a"].rip.interfaces[0].name == "ethernet1/4"
    assert routers["vr-b"].bgp.enable is None
    assert config.logical_routers[0].vrfs[0].routing_protocol["bgp"]["router-id"] == "10.255.0.1"

    integrated = build_panos_config((FIXTURES / "integrated_firewall.xml").read_text())
    assert integrated.virtual_routers[0].static_routes[0].destination == "0.0.0.0/0"


def test_routing_contract_preserves_explicit_state_scope_inventory_and_redaction(assert_source_contract):
    secret = "routing-secret-value"
    config = build_panos_config(
        f"""<config><devices><entry name='fw'><network><virtual-router>
          <entry name='explicit'><interface><member>ethernet1/1</member></interface><protocol><bgp><enable>no</enable><peer-group><entry name='group'><peer><entry name='peer'><peer-as>65002</peer-as><future-nested>keep-nested</future-nested><future-password>{secret}</future-password></entry></peer></entry></peer-group></bgp></protocol><future-field>keep</future-field></entry>
          <entry name='missing'/>
        </virtual-router></network></entry></devices></config>"""
    )
    explicit, missing = config.virtual_routers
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
    router = config.virtual_routers[0]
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
    ospf, ospfv3 = config.virtual_routers[0].ospf, config.virtual_routers[0].ospfv3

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
    </entry></virtual-router></network></shared></config>""").virtual_routers[0].ospf
    assert absent.areas[0].ranges is None and absent.export_rules is None
