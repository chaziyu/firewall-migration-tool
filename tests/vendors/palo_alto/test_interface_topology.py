from fwmigrate.vendors.palo_alto.native import build_derived_views
from fwmigrate.vendors.palo_alto.relationships.topology import build_topology_relationships, pan_topology_object_id
from fwmigrate.vendors.palo_alto.source_builder import build_panos_config
from fwmigrate.vendors.palo_alto.source_report import PaloAltoSourceReporter
from fwmigrate.vendors.palo_alto.source_model import pan_scope_identity

import pytest


def test_interfaces_preserve_parent_aggregate_and_tunnel_relationships():
    source = """<config><devices><entry name='fw'><network><interface>
      <ethernet><entry name='ethernet1/1'><layer3><aggregate-group>ae1</aggregate-group><units><entry name='ethernet1/1.10'/></units></layer3></entry></ethernet>
      <aggregate-ethernet><entry name='ae1'><layer3/></entry></aggregate-ethernet><tunnel><units><entry name='tunnel.1'/></units></tunnel>
      <ipsec><entry name='vpn'><tunnel-interface>tunnel.1</tunnel-interface></entry></ipsec>
    </interface></network></entry></devices></config>"""
    config = build_panos_config(source)
    topology = build_derived_views(config).interface_topology
    by_interface = {item.interface: item for item in topology}
    scope = config.interfaces[0].scope
    assert by_interface["ethernet1/1.10"].parent == "ethernet1/1"
    assert by_interface["ethernet1/1.10"].scope == by_interface["ethernet1/1"].scope
    assert by_interface["ethernet1/1"].aggregate == "ae1"
    assert by_interface["tunnel.1"].attached_tunnels == ("vpn",)
    assert scope is not None and by_interface["ethernet1/1"].scope == pan_scope_identity(scope)


@pytest.mark.parametrize("router_import, warning", [("", False), ("<virtual-router/>", True),
    ("<virtual-router><member>other</member></virtual-router>", True),
    ("<virtual-router><member>vr</member></virtual-router>", False)])
def test_absent_router_import_is_unknown_but_explicit_exclusion_is_reported(router_import, warning):
    source = f"""<config><devices><entry name="fw"><network>
      <interface><ethernet><entry name="ethernet1/1"><layer3/></entry></ethernet></interface>
      <virtual-router><entry name="vr"><interface><member>ethernet1/1</member></interface></entry></virtual-router>
      </network><vsys><entry name="vsys1"><import><network><interface><member>ethernet1/1</member></interface>
      {router_import}</network></import></entry></vsys></entry></devices></config>"""
    config = build_panos_config(source)
    before = config.model_dump()
    topology = build_derived_views(config).interface_topology[0]
    assert ("virtual-router member is not imported into this VSYS" in topology.issues) is warning
    assert topology.virtual_routers == ("vr",)
    assert config.model_dump() == before


def test_topology_ids_edges_child_counts_and_physical_ancestry_are_stable():
    source = """<config><devices><entry name='fw'><network><interface>
      <ethernet>
        <entry name='ethernet1/1'><layer3><aggregate-group>ae1</aggregate-group><units>
          <entry name='ethernet1/1.10'><tag>10</tag></entry><entry name='ethernet1/1.20'><tag>20</tag></entry>
        </units></layer3></entry>
        <entry name='ethernet1/2'><layer3><aggregate-group>ae1</aggregate-group></layer3></entry>
      </ethernet>
      <aggregate-ethernet><entry name='ae1'><layer3><units><entry name='ae1.100'><tag>100</tag></entry></units></layer3></entry></aggregate-ethernet>
      <tunnel><units><entry name='tunnel.10'/></units></tunnel>
    </interface></network></entry></devices></config>"""
    config = build_panos_config(source)
    derived = build_derived_views(config)
    by_name = {row.interface: row for row in derived.interface_topology}
    ae = by_name['ae1']
    member = by_name['ethernet1/1']
    physical_unit = by_name['ethernet1/1.10']
    ae_unit = by_name['ae1.100']

    assert ae.physical_interfaces == ('ethernet1/1', 'ethernet1/2')
    assert member.physical_interfaces == ('ethernet1/1',)
    assert physical_unit.physical_interfaces == ('ethernet1/1',)
    assert ae_unit.physical_interfaces == ('ethernet1/1', 'ethernet1/2')
    assert member.topology_parent_id == ae.topology_id
    assert member.parent_relation == 'aggregate-membership'
    assert physical_unit.topology_parent_id == member.topology_id
    assert physical_unit.parent_relation == 'structural-parent'
    assert ae.topology_child_count == 3
    assert member.topology_child_count == 2
    assert (ae.topology_depth, member.topology_depth, physical_unit.topology_depth) == (0, 1, 2)
    assert len({row.topology_id for row in derived.interface_topology}) == len(derived.interface_topology)
    assert derived.interface_topology == build_derived_views(build_panos_config(source)).interface_topology
    assert any(edge.relation_type == 'aggregate-membership' and edge.status == 'RESOLVED'
               and edge.source_id == member.topology_id and edge.target_id == ae.topology_id
               for edge in derived.topology_relationships)


def test_topology_without_reference_index_keeps_router_edge_targets_as_typed_interface_ids():
    config = build_panos_config("""<config><devices><entry name='fw'><network>
      <interface><ethernet><entry name='ethernet1/1'><layer3/></entry></ethernet></interface>
      <virtual-router><entry name='vr'><interface><member>ethernet1/1</member></interface></entry></virtual-router>
      </network></entry></devices></config>""")
    topology, edges = build_topology_relationships(config)

    interface = next(item for item in config.interfaces if item.name == "ethernet1/1")
    edge = next(item for item in edges if item.relation_type == "virtual-router-interface-membership")
    assert edge.status == "RESOLVED"
    assert edge.target_id == pan_topology_object_id("interface", interface)
    assert edge.target_id == next(item.topology_id for item in topology if item.interface == "ethernet1/1")
def test_aggregate_ambiguity_and_duplicate_names_are_not_last_write_wins():
    source = """<config><devices><entry name='fw'><network><interface>
      <ethernet><entry name='ethernet1/1'><layer3><aggregate-group>ae1</aggregate-group></layer3></entry></ethernet>
      <aggregate-ethernet><entry name='ae1'><layer3/></entry><entry name='ae1'><layer2/></entry></aggregate-ethernet>
    </interface></network></entry></devices></config>"""
    config = build_panos_config(source)
    derived = build_derived_views(config)
    member, first_ae, second_ae = derived.interface_topology
    edge = next(edge for edge in derived.topology_relationships if edge.relation_type == 'aggregate-membership')

    assert edge.status == 'AMBIGUOUS'
    assert edge.target_id is None
    assert member.topology_parent_id is None
    assert any('ambiguous' in issue for issue in member.issues)
    assert first_ae.topology_id != second_ae.topology_id
    assert all(row.topology_depth == 0 for row in derived.interface_topology)


def test_ipsec_edges_resolve_gateway_endpoint_and_logical_tunnel_independently():
    source = """<config><devices><entry name='fw'><network>
      <interface><ethernet><entry name='ethernet1/1'><layer3/></entry></ethernet>
        <tunnel><units><entry name='tunnel.10'/></units></tunnel></interface>
      <ike><gateway><entry name='ike-a'><local-address><interface>ethernet1/1</interface><ip>203.0.113.10</ip></local-address></entry></gateway></ike>
      <ipsec><entry name='vpn-a'><tunnel-interface>tunnel.10</tunnel-interface><auto-key><ike-gateway><member>ike-a</member></ike-gateway></auto-key></entry></ipsec>
    </network></entry></devices></config>"""
    config = build_panos_config(source)
    derived = build_derived_views(config)
    by_name = {row.interface: row for row in derived.interface_topology}
    edges = {(edge.relation_type, edge.status, edge.target_name) for edge in derived.topology_relationships}

    assert ('ike-local-interface', 'RESOLVED', 'ethernet1/1') in edges
    assert ('ipsec-tunnel-interface', 'RESOLVED', 'tunnel.10') in edges
    assert ('ipsec-ike-gateway', 'RESOLVED', 'ike-a') in edges
    tunnel_edge = next(edge for edge in derived.topology_relationships if edge.relation_type == 'ipsec-tunnel-interface')
    assert tunnel_edge.target_id == by_name['tunnel.10'].topology_id
    gateway_edge = next(edge for edge in derived.topology_relationships if edge.relation_type == 'ipsec-ike-gateway')
    assert gateway_edge.target_id == pan_topology_object_id('ike-gateway', config.ike_gateways[0])
    assert by_name['tunnel.10'].attached_tunnels == ('vpn-a',)


def test_manual_ipsec_and_globalprotect_tunnel_endpoints_are_explicit_scoped_edges():
    source = """<config><devices><entry name='fw'><network>
      <interface><ethernet><entry name='ethernet1/1'><layer3/></entry></ethernet>
        <tunnel><units><entry name='tunnel.10'/><entry name='tunnel.20'/></units></tunnel></interface>
      <ipsec><entry name='manual-vpn'><tunnel-interface>tunnel.10</tunnel-interface><manual-key>
        <local-address><interface>ethernet1/1</interface><ip>203.0.113.1</ip><floating-ip>203.0.113.2</floating-ip></local-address>
      </manual-key></entry></ipsec>
      <global-protect><global-protect-gateway><entry name='gp-gateway'><tunnel-mode>yes</tunnel-mode><local-address><interface>ethernet1/1</interface><ip-address-family>ipv4</ip-address-family></local-address></entry></global-protect-gateway></global-protect>
      </network><network><tunnel><global-protect-gateway><entry name='gp-gateway'><tunnel-interface>tunnel.20</tunnel-interface></entry></global-protect-gateway></tunnel></network>
      </entry></devices></config>"""
    config = build_panos_config(source)
    derived = build_derived_views(config)
    by_relation = {(edge.relation_type, edge.status, edge.target_name) for edge in derived.topology_relationships}

    manual = config.ipsec_tunnels[0]
    assert manual.key_type == "manual"
    assert manual.manual_key_interface == "ethernet1/1"
    assert manual.manual_key_local_ip == "203.0.113.1"
    assert manual.manual_key_local_floating_ip == "203.0.113.2"
    assert ("ipsec-manual-local-interface", "RESOLVED", "ethernet1/1") in by_relation
    assert ("globalprotect-tunnel-interface", "RESOLVED", "tunnel.20") in by_relation
    assert ("globalprotect-gateway-local-interface", "RESOLVED", "ethernet1/1") in by_relation
    assert len(config.globalprotect_tunnel_bindings) == 1
    assert any(item.owner_family == "globalprotect-gateway-tunnel-binding"
               and item.status == "RESOLVED" and item.reference_name == "tunnel.20"
               for item in derived.reference_resolutions)
    reporter = PaloAltoSourceReporter()
    preview = reporter.build_preview(reporter.analyze_source(source))
    preview_rows = preview["sections"]["interface_topology"]
    gp_row = next(row for row in preview_rows if row["object_family"] == "globalprotect-gateway")
    tunnel_row = next(row for row in preview_rows if row["name"] == "tunnel.20" and row["object_family"] == "interface")
    assert gp_row["topology_parent_id"] == tunnel_row["topology_id"]
    gp_details = preview["sections"]["globalprotect_gateways"][0]
    assert any(edge["relation_type"] == "globalprotect-tunnel-interface" and edge["target_id"] == tunnel_row["topology_id"]
               for edge in gp_details["topology_relationships"])


@pytest.mark.parametrize(("imported", "status"), [("", "UNRESOLVED"),
    ("<import><network><interface><member>ethernet1/1</member></interface></network></import>", "RESOLVED")])
def test_gateway_endpoint_requires_visible_scope_or_explicit_vsys_import(imported, status):
    source = f"""<config><devices><entry name='fw'><network><interface>
      <ethernet><entry name='ethernet1/1'><layer3/></entry></ethernet>
      </interface></network><vsys><entry name='vsys1'>{imported}<network><ike><gateway>
      <entry name='ike-a'><local-address><interface>ethernet1/1</interface></local-address></entry>
      </gateway></ike></network></entry></vsys></entry></devices></config>"""
    derived = build_derived_views(build_panos_config(source))
    edge = next(edge for edge in derived.topology_relationships if edge.relation_type == "ike-local-interface")
    assert edge.status == status


def test_vlan_virtual_wire_gre_routing_sdwan_and_ha_edges_preserve_configured_scope():
    source = """<config><devices><entry name='fw'><network>
      <interface><ethernet>
        <entry name='ethernet1/1'><layer3><sdwan-link-settings><enable>yes</enable><sdwan-interface-profile>wan-profile</sdwan-interface-profile></sdwan-link-settings></layer3></entry>
        <entry name='ethernet1/2'><layer3/></entry>
      </ethernet><vlan><units><entry name='vlan.100'/></units></vlan><tunnel><units><entry name='tunnel.10'/></units></tunnel></interface>
      <vlan><entry name='vlan-100'><interface><member>ethernet1/1</member></interface><virtual-interface>vlan.100</virtual-interface></entry></vlan>
      <virtual-wire><entry name='vw-1'><interface1>ethernet1/1</interface1><interface2>ethernet1/2</interface2></entry></virtual-wire>
      <tunnel><gre><entry name='gre-1'><local-address><interface>ethernet1/1</interface></local-address><tunnel-interface>tunnel.10</tunnel-interface></entry></gre></tunnel>
      <sdwan><interface-profile><entry name='wan-profile'/></interface-profile></sdwan>
      <virtual-router><entry name='vr'><interface><member>ethernet1/1</member></interface></entry></virtual-router>
      <logical-router><entry name='lr'><vrf><entry name='blue'><interface><member>ethernet1/2</member></interface></entry></vrf></entry></logical-router>
      </network><deviceconfig><high-availability><interface><ha1><port>ha1-a</port></ha1><ha2><port>ha2-a</port></ha2></interface></high-availability></deviceconfig>
      </entry></devices></config>"""
    derived = build_derived_views(build_panos_config(source))
    relations = {(edge.relation_type, edge.status, edge.source_name, edge.target_name) for edge in derived.topology_relationships}

    for expected in (
        ("vlan-interface-member", "RESOLVED", "vlan-100", "ethernet1/1"),
        ("vlan-layer3-interface", "RESOLVED", "vlan-100", "vlan.100"),
        ("virtual-wire-endpoint", "RESOLVED", "vw-1", "ethernet1/1"),
        ("virtual-wire-endpoint", "RESOLVED", "vw-1", "ethernet1/2"),
        ("gre-local-interface", "RESOLVED", "gre-1", "ethernet1/1"),
        ("gre-tunnel-interface", "RESOLVED", "gre-1", "tunnel.10"),
        ("virtual-router-interface-membership", "RESOLVED", "vr", "ethernet1/1"),
        ("logical-router-interface-membership", "RESOLVED", "lr/blue", "ethernet1/2"),
        ("sdwan-interface-profile", "RESOLVED", "ethernet1/1", "wan-profile"),
        ("ha-interface-assignment", "SOURCE_ONLY", "high-availability", "ha1-a"),
        ("ha-interface-assignment", "SOURCE_ONLY", "high-availability", "ha2-a"),
    ):
        assert expected in relations
    assert any(item.owner_family == "logical-router-vrf" and item.status == "RESOLVED" and item.reference_name == "ethernet1/2"
               for item in derived.reference_resolutions)
    assert any(item.owner_family == "gre-tunnel" and item.owner_field == "local_address.interface"
               and item.status == "RESOLVED" and item.reference_name == "ethernet1/1"
               for item in derived.reference_resolutions)


def test_multiple_gateways_and_shared_ipsec_tunnel_interface_keep_all_actual_edges():
    source = """<config><devices><entry name='fw'><network><interface>
      <ethernet><entry name='ethernet1/1'><layer3/></entry><entry name='ethernet1/2'><layer3/></entry></ethernet>
      <tunnel><units><entry name='tunnel.10'/></units></tunnel></interface>
      <ike><gateway>
        <entry name='ike-a'><local-address><interface>ethernet1/1</interface></local-address></entry>
        <entry name='ike-b'><local-address><interface>ethernet1/2</interface></local-address></entry>
      </gateway></ike>
      <ipsec>
        <entry name='vpn-a'><tunnel-interface>tunnel.10</tunnel-interface><auto-key><ike-gateway><member>ike-a</member><member>ike-b</member></ike-gateway></auto-key></entry>
        <entry name='vpn-b'><tunnel-interface>tunnel.10</tunnel-interface><auto-key><ike-gateway><member>ike-b</member></ike-gateway></auto-key></entry>
      </ipsec>
      </network></entry></devices></config>"""
    reporter = PaloAltoSourceReporter()
    analysis = reporter.analyze_source(source)
    edges = analysis.derived.topology_relationships
    ike_edges = [edge for edge in edges if edge.relation_type == "ipsec-ike-gateway"]
    endpoint_edges = [edge for edge in edges if edge.relation_type == "ike-local-interface"]
    assert {(edge.source_name, edge.target_name, edge.status) for edge in ike_edges} == {
        ("vpn-a", "ike-a", "RESOLVED"), ("vpn-a", "ike-b", "RESOLVED"), ("vpn-b", "ike-b", "RESOLVED")
    }
    assert {(edge.source_name, edge.target_name, edge.status) for edge in endpoint_edges} == {
        ("ike-a", "ethernet1/1", "RESOLVED"), ("ike-b", "ethernet1/2", "RESOLVED")
    }
    preview_rows = reporter.build_preview(analysis)["sections"]["interface_topology"]
    tunnel_interface = next(row for row in preview_rows if row["name"] == "tunnel.10" and row["object_family"] == "interface")
    attached = [row for row in preview_rows if row.get("topology_parent_id") == tunnel_interface["topology_id"]]
    assert {row["name"] for row in attached} == {"vpn-a", "vpn-b"}
    assert tunnel_interface["topology_child_count"] == 2
