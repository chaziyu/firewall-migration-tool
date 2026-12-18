"""Synthetic VMS snapshot tests. Never load customer archives in CI."""
import zipfile

from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import map_deployment
from fwmigrate.vendors.cisco_ftd.fmc.backup.snapshot import add_snapshot_vpn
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
    assert config.s2s_vpn_endpoints[0].source_attributes["parent_topology_id"] == "3"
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
