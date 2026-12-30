"""Synthetic VMS snapshot tests. Never load customer archives in CI."""
import zipfile

from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import map_deployment
from fwmigrate.vendors.cisco_ftd.fmc.backup.snapshot.adapter import add_snapshot_vpn
from fwmigrate.vendors.cisco_ftd.web_report import build_ftd_preview
from types import SimpleNamespace


def _snapshot(tmp_path, xml):
    path = tmp_path / "sample.zip"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("snapshot.xml", xml)
    config = map_deployment([], "1", "2")
    add_snapshot_vpn(config, path)
    return config


def test_vpn_snapshot_links_explicit_group_and_target_only(tmp_path):
    xml = """<vms-policy-data version="3.0">
    <vms-reusable-objects><vms-object id="41"><name>group</name><type>ASA_Group_Policy</type>
    <data ssl-enabled="true" password="forbidden"/></vms-object></vms-reusable-objects>
    <vms-prov-vpns>
      <vms-vpn id="1"><type>RA.VPNH.VPN</type><name>Remote</name>
        <vpn-sub-sopology id="2"><type>RA.VPNH.SUBTOPO.REMOTE_ACCESS</type></vpn-sub-sopology></vms-vpn>
      <vms-vpn id="3"><type>VPNH.VPN</type><name>Site</name>
        <vpn-sub-sopology id="4"><type>VPNH.SUBTOPO.POINT_TO_POINT</type>
          <peer id="5"><type>VPNH.PEER.PEER</type><name>Branch</name></peer></vpn-sub-sopology></vms-vpn>
    </vms-prov-vpns>
    <vms-policy-hierarchy><vms-policy-group id="6" type="PG.RA.F1TunnelGroupPolicy">
      <vms-policy-container><vms-policies><vms-policy id="7" default-group-policy-bb-id="41">
        <type>F1TunnelGroupPolicy</type><name>Profile</name><global-shared-key>forbidden</global-shared-key>
      </vms-policy></vms-policies></vms-policy-container>
    </vms-policy-group></vms-policy-hierarchy>
    <vms-policy-assignments><vms-assignment-src id="6" type="PG.RA.F1TunnelGroupPolicy">
      <vms-assignment-target id="2" type="RA.VPNH.SUBTOPO.REMOTE_ACCESS"/>
    </vms-assignment-src></vms-policy-assignments></vms-policy-data>"""
    config = _snapshot(tmp_path, xml)
    profile, = config.ra_vpn_connection_profiles
    assert profile.parent_policy_id == "1" and profile.default_group_policy.source_id == "41"
    profile_provenance = profile.source_provenance
    assert profile_provenance is not None
    assert profile_provenance.parent_keys == ("6", "1")
    assert profile_provenance.scope.revision == "2"
    assert config.s2s_vpn_endpoints[0].source_attributes["parent_topology_id"] == "3"
    assert config.s2s_vpn_endpoints[0].source_provenance.parent_keys == ("3", "4")
    assert config.group_policies[0].raw_extra == {"ssl-enabled": "true"}
    assert "forbidden" not in config.model_dump_json()
    ambiguous = _snapshot(tmp_path, xml.replace('id="2" type="RA.', 'id="8" type="RA.'))
    assert ambiguous.ra_vpn_connection_profiles[0].parent_policy_id is None
    assert ambiguous.source_metadata["vms_vpn"]["counts"]["unverified_assignment"] == 1


def test_snapshot_rejects_entities_and_does_not_fabricate_vpn(tmp_path):
    config = _snapshot(tmp_path, '<!DOCTYPE x [<!ENTITY y "bad">]><vms-policy-data version="3.0"/>')
    assert config.source_metadata["vms_vpn"]["status"] == "UNAVAILABLE"
    assert not config.ra_vpn_policies and not config.s2s_vpn_topologies


def test_resource_sections_exclude_keys_and_do_not_inflate_intelligence():
    config = map_deployment([
        ("objects", None, "FileList", {"name": "files", "files": ["forbidden"]}),
        ("objects", None, "PKI_ExternalCA", {"name": "ca", "public_key": "forbidden", "cert": "forbidden"}),
        ("policies", None, "NetworkDiscovery", {"name": "discovery", "hrules": [{"action": "sample"}]}),
    ], "1", "2")
    assert "forbidden" not in config.model_dump_json()
    for key in ("file_lists", "external_ca_metadata", "network_discovery", "security_intelligence"):
        rows = build_ftd_preview(SimpleNamespace(config=config), detail_section=key)["rows"]
        assert len(rows) == (0 if key == "security_intelligence" else 1)


def test_vms_bindings_are_snapshot_local_and_do_not_export_sensitive_material(tmp_path):
    config = _snapshot(tmp_path, """<vms-policy-data version="3.0">
      <vms-reusable-objects>
        <vms-object id="21"><type>PoolObjectIPv4</type><name>Pool</name><data>
          <address>192.0.2.10-192.0.2.20</address><mask>255.255.255.0</mask></data></vms-object>
        <vms-object id="22"><type>Network</type><name>Protected</name><data><networks>
          <address>198.51.100.0</address><mask>255.255.255.0</mask></networks></data></vms-object>
        <vms-object id="23"><type>TransformSet2</type><data><encryption-list>AES</encryption-list>
          <integrity-list>SHA256</integrity-list><psk>forbidden</psk></data></vms-object>
        <vms-object id="24"><type>ASA_Group_Policy</type><data><internal-group-avps>
          <key>gpSplitTunnelPolicy</key><value>specified</value></internal-group-avps>
          <internal-group-avps><key>password</key><value>forbidden</value></internal-group-avps></data></vms-object>
      </vms-reusable-objects>
      <vms-prov-vpns><vms-vpn id="1"><type>VPNH.VPN</type><associated-device-id>20</associated-device-id>
      <vpn-sub-sopology id="2"><type>VPNH.SUBTOPO.POINT_TO_POINT</type><peer id="3">
      <type>VPNH.PEER.PEER</type><associated-device-id>20</associated-device-id><policy-map><value><vms-policies>
      <vms-policy network-id="22"><type>ProtectedNetwork</type></vms-policy>
      <vms-policy VTI="false" tunnel-source-interface-id="999"><type>VpnInterface</type></vms-policy>
      </vms-policies></value></policy-map></peer></vpn-sub-sopology></vms-vpn></vms-prov-vpns>
      <vms-policy id="4" cloud-timeout="0" password="forbidden"><type>FilesMalwareSettings</type></vms-policy>
      <vms-policy id="5" ssl-policy="7"><type>SSLPolicySettings</type></vms-policy>
    </vms-policy-data>""")
    assert config.address_pools[0].end_address == "192.0.2.20"
    assert config.group_policies[0].split_tunnel_policy == "specified"
    assert config.ipsec_proposals[0].encryption_algorithms == ["AES"]
    peer, = config.s2s_vpn_endpoints
    assert peer.source_attributes["device_relation"] == "same-device"
    network, interface = peer.raw_extra["policies"]
    assert network["bindings"]["network-id"][0]["literals"][0]["address"] == "198.51.100.0"
    assert interface["bindings"]["tunnel-source-interface-id"][0]["status"] == "Unresolved"
    assert interface["VTI"] == "false"
    assert len(config.native_resources) == 2 and not config.decryption_policies
    assert "forbidden" not in config.model_dump_json()


def test_vpn_acl_links_and_shared_interface_are_evidence_only(tmp_path):
    from fwmigrate.vendors.cisco_ftd.fmc.backup.lina import add_selected_lina
    from fwmigrate.vendors.cisco_ftd.derived import build_ftd_derived_views

    path = tmp_path / "cli"
    path.write_text("access-list VPN extended permit ip host 192.0.2.1 198.51.100.0 255.255.255.0\n"
                    "crypto map MAP 10 match address VPN\ncrypto map MAP interface outside\n"
                    "route outside 0.0.0.0 0.0.0.0 192.0.2.1\n"
                    "nat (inside,outside) source static LOCAL LOCAL\n"
                    "tunnel-group remote ipsec-attributes\n ikev2 local-authentication pre-shared-key forbidden\n")
    config = map_deployment([], "1", "2")
    add_selected_lina(config, path, "member", byte_limit=4096)
    route = config.static_routes[0].source_attributes["source_provenance"]
    assert route["source_plane"] == "fmc-backup-lina"
    assert route["archive_member"] == "member"
    assert route["line_range"] == [4, 4]
    policy = config.nat_policies[0]
    nat_record = next(iter(policy.manual_rules_before_auto or policy.auto_rules or policy.manual_rules_after_auto))
    nat_rule = nat_record.source_attributes["source_provenance"]
    assert nat_rule["source_path"] == "lina/nat" and nat_rule["line_range"] == [5, 5]
    acl, clause, binding = build_ftd_derived_views(config).archived_vpn_rows
    assert acl["name"] == "VPN" and clause["acl_lines"] == [1]
    assert binding["same_interface_route_lines"] == [4] and binding["same_interface_nat_lines"] == [5]
    assert "forbidden" not in config.model_dump_json()


def test_ra_vpn_snapshot_resolves_typed_references_and_skips_sentinels(tmp_path):
    xml = """<vms-policy-data version="3.0">
    <vms-reusable-objects>
      <vms-object id="101"><name>Remote_Pool</name><type>PoolObjectIPv4</type>
        <data><address>192.0.2.10-192.0.2.50</address><mask>255.255.255.0</mask></data></vms-object>
      <vms-object id="102"><name>Corp_GroupPolicy</name><type>ASA_Group_Policy</type>
        <data is-internal="true" ssl-anyconnect-enabled="true" ike2-enabled="false"
              primary-dns="105" secondary-dns="-1" split-tunnel-dNSEnable="false">
          <internal-group-avps><key>gpSplitTunnelPolicy</key><value>tunnelall</value></internal-group-avps>
          <internal-group-avps><key>gpIPv6SplitTunnelPolicy</key><value>tunnelall</value></internal-group-avps>
          <internal-group-avps><key>gpVpnTunnelProtocolIKEv2</key><value>true</value></internal-group-avps>
          <internal-group-avps><key>gpSplitDns</key><value>example.test</value></internal-group-avps>
        </data></vms-object>
      <vms-object id="103"><name>Radius_Group</name><type>AAAGroupServer</type><data/></vms-object>
      <vms-object id="104"><name>Corp_Realm</name><type>IdentityRealm</type><data/></vms-object>
      <vms-object id="105"><name>DNS_Host</name><type>Network</type>
        <data><networks><address>198.51.100.53</address><mask>255.255.255.255</mask></networks></data></vms-object>
    </vms-reusable-objects>
    <vms-prov-vpns>
      <vms-vpn id="1"><type>RA.VPNH.VPN</type><name>Corp_RA</name>
        <vpn-sub-sopology id="2"><type>RA.VPNH.SUBTOPO.REMOTE_ACCESS</type></vpn-sub-sopology></vms-vpn>
    </vms-prov-vpns>
    <vms-policy-hierarchy><vms-policy-group id="6" type="PG.RA.F1TunnelGroupPolicy">
      <vms-policy-container><vms-policies>
        <vms-policy id="7" default-group-policy-bb-id="102" authentication-realm="104"
                    authorization-realm="-1" accounting-realm="-1" fallback-realm="-1"
                    authentication-server-group="103" authorization-server-group="103"
                    accounting-server-group="-1" global-address-pools="101"
                    authentication-type="aaa" authorization-required="false"
                    secondary-authentication-required="true" authentication-server-group-use-local="false">
          <type>F1TunnelGroupPolicy</type><name>Corp_Profile</name>
        </vms-policy>
      </vms-policies></vms-policy-container>
    </vms-policy-group></vms-policy-hierarchy>
    <vms-policy-assignments><vms-assignment-src id="6" type="PG.RA.F1TunnelGroupPolicy">
      <vms-assignment-target id="2" type="RA.VPNH.SUBTOPO.REMOTE_ACCESS"/>
    </vms-assignment-src></vms-policy-assignments></vms-policy-data>"""
    config = _snapshot(tmp_path, xml)
    profile, = config.ra_vpn_connection_profiles
    assert profile.address_pools[0].name == "Remote_Pool"
    assert profile.default_group_policy.name == "Corp_GroupPolicy"
    assert profile.realm.name == "Corp_Realm"
    assert profile.authentication_server.name == "Radius_Group"
    assert profile.authorization.name == "Radius_Group"
    assert profile.accounting_server is None
    assert profile.connection_settings == {
        "authorization_required": False,
        "secondary_authentication_required": True,
        "use_local_auth": False,
    }

    gp, = config.group_policies
    assert gp.dns_servers == ["198.51.100.53"]
    assert gp.protocols == ["SSL/AnyConnect", "IKEv2"]
    assert gp.connection_settings == {
        "is_internal": True,
        "split_tunnel_dns_enabled": False,
        "ipv6_split_tunnel_policy": "tunnelall",
    }

    ra_pol, = config.ra_vpn_policies
    assert [r.name for r in ra_pol.connection_profiles] == ["Corp_Profile"]
    assert [r.name for r in ra_pol.group_policies] == ["Corp_GroupPolicy"]
    assert [r.name for r in ra_pol.address_pools] == ["Remote_Pool"]
    assert [r.name for r in ra_pol.realms] == ["Corp_Realm"]
    from fwmigrate.vendors.cisco_ftd.derived import build_ftd_derived_views

    derived = build_ftd_derived_views(config)
    assert any(edge["field"] == "realm" and edge["target_name"] == "Corp_Realm"
               for edge in derived.resolved_references)
    assert not any(issue.field == "realm" for issue in derived.unresolved_references)

    profile_row, = build_ftd_preview(SimpleNamespace(config=config), detail_section="ra_vpn_connection_profiles")["rows"]
    assert profile_row["address_pools"] == ["Remote_Pool"]
    assert profile_row["default_group_policy"] == "Corp_GroupPolicy"
    assert profile_row["authentication_server"] == "Radius_Group"
    assert profile_row["realm"] == "Corp_Realm"
    assert profile_row["secondary_auth_required"] is True

    gp_row, = build_ftd_preview(SimpleNamespace(config=config), detail_section="group_policies")["rows"]
    assert gp_row["protocols"] == ["SSL/AnyConnect", "IKEv2"]
    assert gp_row["dns_servers"] == ["198.51.100.53"]
    assert gp_row["ipv6_split_tunnel_policy"] == "tunnelall"

    pool_row, = build_ftd_preview(SimpleNamespace(config=config), detail_section="address_pools")["rows"]
    assert pool_row["start_address"] == "192.0.2.10"
    assert pool_row["end_address"] == "192.0.2.50"
    assert pool_row["mask"] == "255.255.255.0"
