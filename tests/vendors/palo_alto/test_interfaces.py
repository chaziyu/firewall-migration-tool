from io import BytesIO

import pytest
from openpyxl import load_workbook

from tests.support.analysis import read_fixture

from fwmigrate.vendors.palo_alto.export.excel import export_panos_excel
from fwmigrate.vendors.palo_alto.model.network.interface import PANInterface, PANInterfaceImport
from tests.support.palo_alto_semantics import build_semantic_test_view
from fwmigrate.vendors.palo_alto.relationships.topology import build_topology_relationships, pan_topology_object_id
from fwmigrate.vendors.palo_alto.source_builder import build_panos_config
from fwmigrate.vendors.palo_alto.model.common.scope import pan_scope_identity
from fwmigrate.vendors.palo_alto.source_report import PaloAltoSourceReporter
from fwmigrate.vendors.palo_alto.web_report import build_panos_preview


def test_interface_families_units_and_imports_are_extracted_from_source():
    config = build_panos_config(read_fixture("palo_alto/interfaces_extended.xml"))
    interfaces = {item.name: item for item in config.network.interfaces}
    units = {item.name: item for item in config.network.interface_units}

    assert interfaces["ethernet1/1"].mode == "layer3"
    assert interfaces["ethernet1/1"].ipv4_addresses == ["192.0.2.1/24", "192.0.2.10/24"]
    assert interfaces["ae1"].interface_family == "aggregate-ethernet"
    assert units["ethernet1/1.10"].parent == "ethernet1/1"
    assert units["ethernet1/2.20"].raw_extra["future-l2"] == "keep-l2"
    assert units["tunnel.1"].parent is None
    assert units["tunnel.1"].source_path.endswith("tunnel/units/entry")
    assert units["tunnel.1"].scope.kind == "device"
    assert config.network.interface_imports[0].interfaces == ["ethernet1/1", "ethernet1/2.20"]


def test_interface_contract_preserves_explicit_state_scope_inventory_and_redaction(assert_source_contract):
    secret = "interface-secret-value"
    config = build_panos_config(
        f"""<config><devices><entry name='fw'>
          <network><interface><ethernet>
            <entry name='ethernet1/1'><link-state>no</link-state><layer3><ip><entry name='192.0.2.1/24'/></ip><future-nested>keep-nested</future-nested><future-password>{secret}</future-password></layer3><future-field>keep</future-field></entry>
            <entry name='ethernet1/2'/>
          </ethernet></interface></network>
          <vsys><entry name='vsys1'><import><network><interface><member>ethernet1/1</member></interface></network></import></entry></vsys>
        </entry></devices></config>"""
    )
    explicit, missing = config.network.interfaces
    imported = config.network.interface_imports[0]

    assert isinstance(explicit, PANInterface)
    assert isinstance(imported, PANInterfaceImport)
    assert explicit.link_state == "no"
    assert explicit.ipv4_addresses == ["192.0.2.1/24"]
    assert missing.link_state is None
    assert explicit.raw_extra["future-field"] == "keep"
    assert explicit.raw_extra["layer3"]["future-nested"] == "keep-nested"
    assert imported.interfaces == ["ethernet1/1"]
    assert explicit.scope.kind == "device"
    assert imported.scope.kind == "vsys"
    assert_source_contract(explicit, config)
    assert secret not in str(config.model_dump())


def test_interface_topology_preserves_aggregate_units_and_ipsec_tunnel_attachment():
    config = build_panos_config("""<config><devices><entry name='fw'><network><interface>
      <ethernet><entry name='ethernet1/1'><layer3><aggregate-group>ae1</aggregate-group><units><entry name='ethernet1/1.10'/></units></layer3></entry></ethernet>
      <aggregate-ethernet><entry name='ae1'><layer3/></entry></aggregate-ethernet>
      <tunnel><units><entry name='tunnel.1'/></units></tunnel>
      <ipsec><entry name='vpn1'><tunnel-interface>tunnel.1</tunnel-interface></entry></ipsec>
    </interface></network><vsys><entry name='vsys1'><import><network><interface><member>ethernet1/1</member><member>ethernet1/1.10</member><member>tunnel.1</member></interface></network></import></entry></vsys></entry></devices></config>""")

    derived = build_semantic_test_view(config)
    by_name = {
        (item.scope, item.interface): item
        for item in derived.interface_topology
        if item.scope.startswith("device:")
    }

    assert config.network.interfaces[0].aggregate_group == "ae1"
    assert config.network.interface_units[-1].interface_family == "tunnel"
    assert config.vpn.ipsec_tunnels[0].tunnel_interface == "tunnel.1"
    assert by_name[("device:fw:device:fw", "ethernet1/1")].aggregate == "ae1"
    assert by_name[("device:fw:device:fw", "ethernet1/1.10")].parent == "ethernet1/1"
    assert by_name[("device:fw:device:fw", "ethernet1/1.10")].kind == "subinterface"
    assert by_name[("device:fw:device:fw", "ethernet1/1.10")].path == ("ethernet1/1.10", "ethernet1/1", "ae1")
    assert by_name[("device:fw:device:fw", "ethernet1/1.10")].physical_interfaces == ("ethernet1/1",)
    assert by_name[("device:fw:device:fw", "tunnel.1")].kind == "tunnel"
    assert by_name[("device:fw:device:fw", "tunnel.1")].attached_tunnels == ("vpn1",)


def test_interface_settings_survive_extraction_and_reports():
    source = """<config><devices><entry name='fw'><network><interface><ethernet>
      <entry name='ethernet1/1'><layer3><ndp-proxy><enabled>no</enabled></ndp-proxy>
        <lldp><enable>yes</enable></lldp><netflow-profile>flow</netflow-profile>
        <sdwan-link-settings><enable>yes</enable><ipv6-enable>no</ipv6-enable>
          <upstream-nat><static-ip>192.0.2.20</static-ip><enable>yes</enable><future>keep</future></upstream-nat>
        </sdwan-link-settings><units><entry name='ethernet1/1.10'>
          <ndp-proxy><enabled>yes</enabled></ndp-proxy><lldp><enable>no</enable></lldp>
          <sdwan-link-settings><upstream-nat><enable>no</enable><static-ip/></upstream-nat></sdwan-link-settings>
        </entry></units></layer3></entry><entry name='ethernet1/2'><layer3/></entry>
    </ethernet></interface></network></entry></devices></config>"""
    analysis = PaloAltoSourceReporter().analyze_source(source)
    physical, absent = analysis.config.network.interfaces
    unit = analysis.config.network.interface_units[0]
    assert (physical.ndp_proxy_enabled, physical.lldp_enable, physical.upstream_nat, physical.upstream_nat_static_ip) == ("no", "yes", "yes", "192.0.2.20")
    assert (unit.ndp_proxy_enabled, unit.lldp_enable, unit.upstream_nat, unit.upstream_nat_static_ip) == ("yes", "no", "no", "")
    assert absent.ndp_proxy_enabled is None and absent.lldp_enable is None and absent.upstream_nat_static_ip is None
    assert "upstream_nat_static_ip" in unit.explicit_fields
    assert physical.raw_extra["layer3"]["sdwan-link-settings"]["upstream-nat"]["future"] == "keep"
    preview = build_panos_preview(analysis)
    rows = preview["sections"]["interface_topology"]
    row = next(row for row in rows if row["name"] == "ethernet1/1")
    assert (row["ndp_proxy_enabled"], row["lldp_enable"], row["upstream_nat_static_ip"]) == ("no", "yes", "192.0.2.20")
    output = BytesIO()
    export_panos_excel(analysis, output, profile="full")
    book = load_workbook(BytesIO(output.getvalue()), read_only=True, data_only=True)
    rows = list(book["Interfaces"].values)
    header = next(row for row in rows if "NDP Proxy Enabled" in row)
    row = next(row for row in rows if "ethernet1/1" in row and len(row) > header.index("NDP Proxy Enabled"))
    assert [row[header.index(column)] for column in ("NDP Proxy Enabled", "LLDP Enabled", "Upstream NAT Static IP")] == ["no", "yes", "192.0.2.20"]


def test_conflicting_or_ambiguous_lldp_is_retained_without_guessing():
    source = """<config><devices><entry name='fw'><network><interface><ethernet>
      <entry name='ethernet1/1'><lldp><enable>yes</enable></lldp><layer3><lldp><enable>no</enable></lldp></layer3></entry>
      <entry name='ethernet1/2'><layer3><ndp-proxy><enabled>yes</enabled><enabled>no</enabled></ndp-proxy></layer3></entry>
    </ethernet></interface></network></entry></devices></config>"""
    conflict, ambiguous = PaloAltoSourceReporter().analyze_source(source).config.network.interfaces
    assert conflict.lldp_enable is None
    assert "lldp" in conflict.raw_extra and "lldp" in conflict.raw_extra["layer3"]
    assert ambiguous.ndp_proxy_enabled is None and "ndp-proxy" in ambiguous.raw_extra["layer3"]


def test_interfaces_preserve_parent_aggregate_and_tunnel_relationships():
    source = """<config><devices><entry name='fw'><network><interface>
      <ethernet><entry name='ethernet1/1'><layer3><aggregate-group>ae1</aggregate-group><units><entry name='ethernet1/1.10'/></units></layer3></entry></ethernet>
      <aggregate-ethernet><entry name='ae1'><layer3/></entry></aggregate-ethernet><tunnel><units><entry name='tunnel.1'/></units></tunnel>
      <ipsec><entry name='vpn'><tunnel-interface>tunnel.1</tunnel-interface></entry></ipsec>
    </interface></network></entry></devices></config>"""
    config = build_panos_config(source)
    topology = build_semantic_test_view(config).interface_topology
    by_interface = {item.interface: item for item in topology}
    scope = config.network.interfaces[0].scope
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
    topology = build_semantic_test_view(config).interface_topology[0]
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
    derived = build_semantic_test_view(config)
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
    assert derived.interface_topology == build_semantic_test_view(build_panos_config(source)).interface_topology
    assert any(edge.relation_type == 'aggregate-membership' and edge.status == 'RESOLVED'
               and edge.source_id == member.topology_id and edge.target_id == ae.topology_id
               for edge in derived.topology_relationships)


def test_topology_without_reference_index_keeps_router_edge_targets_as_typed_interface_ids():
    config = build_panos_config("""<config><devices><entry name='fw'><network>
      <interface><ethernet><entry name='ethernet1/1'><layer3/></entry></ethernet></interface>
      <virtual-router><entry name='vr'><interface><member>ethernet1/1</member></interface></entry></virtual-router>
      </network></entry></devices></config>""")
    topology, edges = build_topology_relationships(config)

    interface = next(item for item in config.network.interfaces if item.name == "ethernet1/1")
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
    derived = build_semantic_test_view(config)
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
    derived = build_semantic_test_view(config)
    by_name = {row.interface: row for row in derived.interface_topology}
    edges = {(edge.relation_type, edge.status, edge.target_name) for edge in derived.topology_relationships}

    assert ('ike-local-interface', 'RESOLVED', 'ethernet1/1') in edges
    assert ('ipsec-tunnel-interface', 'RESOLVED', 'tunnel.10') in edges
    assert ('ipsec-ike-gateway', 'RESOLVED', 'ike-a') in edges
    tunnel_edge = next(edge for edge in derived.topology_relationships if edge.relation_type == 'ipsec-tunnel-interface')
    assert tunnel_edge.target_id == by_name['tunnel.10'].topology_id
    gateway_edge = next(edge for edge in derived.topology_relationships if edge.relation_type == 'ipsec-ike-gateway')
    assert gateway_edge.target_id == pan_topology_object_id('ike-gateway', config.vpn.ike_gateways[0])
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
    derived = build_semantic_test_view(config)
    by_relation = {(edge.relation_type, edge.status, edge.target_name) for edge in derived.topology_relationships}

    manual = config.vpn.ipsec_tunnels[0]
    assert manual.key_type == "manual"
    assert manual.manual_key_interface == "ethernet1/1"
    assert manual.manual_key_local_ip == "203.0.113.1"
    assert manual.manual_key_local_floating_ip == "203.0.113.2"
    assert ("ipsec-manual-local-interface", "RESOLVED", "ethernet1/1") in by_relation
    assert ("globalprotect-tunnel-interface", "RESOLVED", "tunnel.20") in by_relation
    assert ("globalprotect-gateway-local-interface", "RESOLVED", "ethernet1/1") in by_relation
    assert len(config.vpn.globalprotect_tunnel_bindings) == 1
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
    derived = build_semantic_test_view(build_panos_config(source))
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
    derived = build_semantic_test_view(build_panos_config(source))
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
    edges = analysis.relationships.topology_relationships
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


def test_selected_zone_nested_fields_and_members_are_source_faithful():
    config = build_panos_config("""<config><shared><zone><entry name='trust'>
      <enable-user-identification>yes</enable-user-identification><enable-device-identification>no</enable-device-identification>
      <network><zone-protection-profile>protect</zone-protection-profile><enable-packet-buffer-protection>yes</enable-packet-buffer-protection>
        <net-inspection>no</net-inspection><log-setting>zone-log</log-setting>
        <prenat-identification><enable-prenat-user-identification>yes</enable-prenat-user-identification><enable-prenat-source-policy-lookup>no</enable-prenat-source-policy-lookup><future-prenat>keep-prenat</future-prenat></prenat-identification>
        <layer3><member>ethernet1/1</member><future-member>keep-member</future-member></layer3>
        <other-list><member>not-a-zone-interface</member></other-list><future-network>keep-network</future-network>
      </network>
      <user-acl><include-list><member>alice</member></include-list><exclude-list><member>guest</member></exclude-list><future-acl>keep-acl</future-acl></user-acl>
      <device-acl><include-list><member>managed</member></include-list></device-acl>
    </entry></zone></shared></config>""")
    zone, = config.network.zones
    assert zone.user_identification == "yes" and zone.device_identification == "no"
    assert zone.network_type == "layer3" and zone.members == ["ethernet1/1"]
    assert zone.zone_protection_profile == "protect" and zone.packet_buffer_protection == "yes"
    assert zone.network_inspection == "no" and zone.log_setting == "zone-log"
    assert zone.pre_nat_user_identification == "yes" and zone.pre_nat_source_policy_lookup == "no"
    assert zone.user_acl_include == ["alice"] and zone.user_acl_exclude == ["guest"]
    assert zone.device_acl_include == ["managed"]
    assert zone.raw_extra["network"]["other-list"]["member"] == "not-a-zone-interface"
    assert zone.raw_extra["network"]["future-network"] == "keep-network"
    assert zone.raw_extra["network"]["prenat-identification"]["future-prenat"] == "keep-prenat"
    assert zone.raw_extra["user-acl"]["future-acl"] == "keep-acl"


def test_selected_zone_without_network_type_does_not_infer_one():
    config = build_panos_config("<config><shared><zone><entry name='empty'><network><zone-protection-profile>protect</zone-protection-profile></network></entry></zone></shared></config>")
    zone, = config.network.zones
    assert zone.network_type is None and zone.members is None
    assert zone.zone_protection_profile == "protect"


def test_zone_network_container_does_not_imply_explicit_membership():
    config = build_panos_config(
        "<config><shared><zone><entry name='protected'><network>"
        "<zone-protection-profile>protect</zone-protection-profile>"
        "</network></entry></zone></shared></config>"
    )
    zone, = config.network.zones

    assert zone.members is None
    assert "members" not in zone.explicit_fields
    assert "zone_protection_profile" in zone.explicit_fields


def test_dhcp_xml_reaches_typed_server_and_preserves_unknown_source():
    config = build_panos_config("""<config><shared><network><dhcp>
      <entry name='dhcp-main'><interface>ethernet1/1</interface><mode>auto</mode>
        <wins><member>192.0.2.2</member></wins><ntp><member>192.0.2.3</member></ntp>
        <ip-pool><entry name='pool-1'><start-ip>192.0.2.10</start-ip><end-ip>192.0.2.20</end-ip><future-field>retain-pool</future-field></entry></ip-pool>
        <reservations><entry name='printer'><ip-address>192.0.2.30</ip-address><mac-address>00:11:22:33:44:55</mac-address></entry></reservations>
        <options><entry name='dns'><code>6</code><ip-values><member>192.0.2.2</member></ip-values></entry></options>
        <future-setting>retain-me</future-setting>
      </entry>
    </dhcp></network></shared></config>""")

    server = config.network.dhcp_servers[0]
    assert server.name == "dhcp-main"
    assert server.interface == "ethernet1/1"
    assert server.mode == "auto"
    assert server.wins == ["192.0.2.2"]
    assert server.ntp == ["192.0.2.3"]
    assert server.ip_pools[0].start_ip == "192.0.2.10"
    assert server.ip_pools[0].end_ip == "192.0.2.20"
    assert server.ip_pools[0].raw_extra["future-field"] == "retain-pool"
    assert server.reservations[0].mac_address == "00:11:22:33:44:55"
    assert server.options[0].code == "6"
    assert server.options[0].ip_values == ["192.0.2.2"]
    assert server.raw_extra["future-setting"] == "retain-me"


def test_selected_interface_server_options_pools_reservations_and_unknowns():
    config = build_panos_config("""<config><shared><network><dhcp><interface><entry name='ethernet1/1'><server>
      <mode>enabled</mode><probe-ip>yes</probe-ip><ip-pool><member>192.0.2.10-192.0.2.20</member></ip-pool>
      <reserved><entry name='printer'><mac>00:11:22:33:44:55</mac><description>printer</description><future-reservation>keep-reservation</future-reservation></entry></reserved>
      <option><lease><timeout>720</timeout></lease><inheritance><source>ethernet1/2</source></inheritance>
        <gateway>192.0.2.1</gateway><subnet-mask>255.255.255.0</subnet-mask><dns><primary>192.0.2.2</primary><secondary>192.0.2.3</secondary><future-dns>keep-dns</future-dns></dns>
        <wins><member>192.0.2.4</member></wins><ntp><member>192.0.2.5</member></ntp><dns-suffix>example.test</dns-suffix>
        <user-defined><entry name='custom'><code>200</code><ascii><member>hello</member></ascii><future-option>keep-option</future-option></entry></user-defined><future-option-root>keep-root</future-option-root>
      </option><future-server>keep-server</future-server>
    </server></entry></interface></dhcp></network></shared></config>""")
    server, = config.network.dhcp_servers
    assert server.interface == "ethernet1/1" and server.mode == "enabled" and server.probe_ip == "yes"
    assert server.lease_type == "timeout" and server.lease_timeout == "720"
    assert server.inheritance_source == "ethernet1/2" and server.gateway == "192.0.2.1"
    assert server.dns_primary == "192.0.2.2" and server.dns_secondary == "192.0.2.3"
    assert server.wins == ["192.0.2.4"] and server.ntp == ["192.0.2.5"]
    assert server.ip_pools[0].value == "192.0.2.10-192.0.2.20"
    assert server.reservations[0].mac_address == "00:11:22:33:44:55" and server.reservations[0].ip_address is None
    assert server.options[0].value_type == "ascii" and server.options[0].ascii_values == ["hello"]
    assert server.raw_extra["server"]["future-server"] == "keep-server"
    assert server.raw_extra["server"]["option"]["future-option-root"] == "keep-root"
    assert server.raw_extra["server"]["option"]["dns"]["future-dns"] == "keep-dns"
    assert server.options[0].raw_extra["future-option"] == "keep-option"
    assert server.reservations[0].raw_extra["future-reservation"] == "keep-reservation"


def test_selected_dhcp_missing_options_stay_unknown_and_unlimited_is_explicit():
    config = build_panos_config("""<config><shared><network><dhcp><interface><entry name='ethernet1/1'><server>
      <option><lease><unlimited/></lease></option>
    </server></entry></interface></dhcp></network></shared></config>""")
    server, = config.network.dhcp_servers
    assert server.lease_type == "unlimited" and server.lease_timeout is None
    assert server.gateway is None and server.subnet_mask is None and server.dns_primary is None


def test_explicit_empty_dhcp_member_lists_remain_empty_not_blank_values():
    config = build_panos_config(
        "<config><shared><network><dhcp><entry name='dhcp-empty'>"
        "<interface>ethernet1/1</interface><wins/><ntp/>"
        "</entry></dhcp></network></shared></config>"
    )
    server, = config.network.dhcp_servers

    assert server.wins == []
    assert server.ntp == []
    assert {"wins", "ntp"} <= server.explicit_fields
