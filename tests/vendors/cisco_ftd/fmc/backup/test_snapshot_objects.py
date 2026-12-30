from io import BytesIO
from types import SimpleNamespace
import zipfile

from openpyxl import load_workbook

from fwmigrate.vendors.cisco_ftd.derived import build_ftd_derived_views
from fwmigrate.vendors.cisco_ftd.export.excel import export_ftd_excel
from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import map_deployment
from fwmigrate.vendors.cisco_ftd.fmc.backup.snapshot.adapter import add_snapshot_vpn
from fwmigrate.vendors.cisco_ftd.web_report import build_ftd_preview
from fwmigrate.vendors.cisco_ftd.fmc.backup.snapshot import objects as snapshot_objects


def test_vms_objects_and_links_remain_separate_from_deployment(tmp_path):
    xml = """<vms-policy-data version="3.0"><vms-reusable-objects>
      <vms-object id="1" group="false"><type>Network</type><name>Host</name><data>
        <networks><format>ipv4</format><address>192.0.2.1</address><mask>32</mask></networks>
      </data></vms-object>
      <vms-object id="2" group="false"><type>Network</type><name>DNS</name><data>
        <networks><format>fqdn</format><address>example.test</address><mask>0</mask></networks>
      </data></vms-object>
      <vms-object id="3" group="false"><type>Network</type><name>Range</name><data>
        <networks><format>ipv4range</format><address>192.0.2.10-192.0.2.20</address></networks>
      </data></vms-object>
      <vms-object id="4" group="true"><type>Network</type><name>Group</name><refs>1,2,3,9</refs></vms-object>
      <vms-object id="9" group="false"><type>Network</type><name>Duplicate A</name></vms-object>
      <vms-object id="9" group="false"><type>Network</type><name>Duplicate B</name></vms-object>
      <vms-object id="5" group="false"><type>PortObject</type><name>Service</name><data>
        <port-objects><protocol>6</protocol><port>80-90</port></port-objects>
      </data></vms-object>
      <vms-object id="6" group="true"><type>PortObject</type><name>Services</name><refs>5</refs></vms-object>
      <vms-object id="7"><type>URLObject</type><name>URL</name><data>
        <url-list>https://example.test/path</url-list><url-list>https://user:secret@example.test</url-list>
      </data></vms-object>
    </vms-reusable-objects></vms-policy-data>"""
    path = tmp_path / "snapshot.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("snapshot.xml", xml)
    config = map_deployment([], "1", "2")
    add_snapshot_vpn(config, path)
    inv = config.snapshot_inventory
    assert not config.network_addresses and not config.network_groups
    assert [(a.address_type, a.value) for a in inv.network_addresses[:3]] == [
        ("Host", "192.0.2.1"), ("FQDN", "example.test"), ("Range", "192.0.2.10-192.0.2.20")]
    assert [r.source_attributes["status"] for r in inv.network_groups[0].members] == [
        "RESOLVED", "RESOLVED", "RESOLVED", "AMBIGUOUS"]
    assert inv.protocol_port_objects[0].port == "80-90"
    assert inv.protocol_port_objects[0].protocol == "tcp"
    assert inv.protocol_port_objects[0].raw_extra["native_protocol_number"] == "6"
    assert inv.port_object_groups[0].members[0].source_id == "vms-object:PortObject:5"
    provenance = inv.network_addresses[0].source_provenance
    assert provenance is not None
    assert provenance.source_plane == "fmc-backup-vms"
    assert provenance.source_path == "vms-reusable-objects/vms-object"
    assert provenance.archive_member == "snapshot.xml"
    assert provenance.scope.archive_id == "1" and provenance.scope.revision == "2"
    duplicate_provenance = [item.source_provenance for item in inv.network_addresses if item.source_id == "vms-object:Network:9"]
    assert [item.occurrence for item in duplicate_provenance if item is not None] == [1, 2]
    assert inv.other_objects[0].raw_extra["unverified_url_count"] == 1
    assert "user:secret" not in config.model_dump_json()
    result = SimpleNamespace(config=config, derived=build_ftd_derived_views(config),
                             validation=SimpleNamespace(issues=[]))
    rows = build_ftd_preview(result, detail_section="archived_object_evidence")["rows"]
    assert sum(row["record_kind"] == "Link" for row in rows) == 5
    assert any(row.get("status") == "AMBIGUOUS" for row in rows)
    out = BytesIO()
    export_ftd_excel(result, out)
    out.seek(0)
    book = load_workbook(out, read_only=True, data_only=True)
    try:
        values = list(book["Archived Objects"].values)
        assert len(values) == len(rows) + 3
        assert "Target ID" in values[2]
    finally:
        book.close()


def test_native_dns_zone_and_aaa_evidence_is_bounded_and_sanitized(monkeypatch):
    import xml.etree.ElementTree as ET

    root = ET.fromstring("""<vms-policy-data><vms-reusable-objects>
      <vms-object id="1" group="true"><type>Network</type><refs>2,3</refs></vms-object>
      <vms-object id="2" group="false"><type>Network</type><data>
        <networks><format>fqdn</format><address>localhost</address></networks>
      </data></vms-object>
      <vms-object id="3" group="false"><type>Network</type></vms-object>
      <vms-object id="4"><type>SecurityZone</type><data><EO><interfaces>
        <device-interface-map-list><sensor_uuid>00000000-0000-0000-0000-000000000001</sensor_uuid>
        <interfaces><interface-list><interface_uuid>00000000-0000-0000-0000-000000000002</interface_uuid>
        </interface-list></interfaces></device-interface-map-list></interfaces></EO></data></vms-object>
      <vms-object id="5"><type>DNSServerGroupObject</type><data><dns-servers>
        [{"dnsIP":"192.0.2.53","literal":true,"password":"secret"}]
      </dns-servers><timeout>5</timeout></data></vms-object>
      <vms-object id="6"><type>AAAGroupServer</type><data><refs>7</refs></data></vms-object>
      <vms-object id="7"><type>AAAServer</type><data><host-name>192.0.2.10</host-name>
        <key>secret</key></data></vms-object>
    </vms-reusable-objects></vms-policy-data>""")
    monkeypatch.setattr(snapshot_objects, "_MAX_LINKS", 2)
    config = map_deployment([], "1", "2")
    snapshot_objects.add_snapshot_objects(config, root)
    inventory = config.snapshot_inventory
    assert inventory.network_addresses[0].value == "localhost"
    assert len(inventory.network_groups[0].members) == 2
    assert not inventory.security_zones[0].interfaces
    assert config.source_metadata["vms_object_limits"]["omitted_links"] == 2
    dns, aaa_group, aaa = inventory.other_objects
    assert dns.raw_extra["dns_servers"] == [{"address": "192.0.2.53", "literal": True}]
    assert aaa_group.raw_extra["omitted_members"] == 1
    assert aaa.raw_extra["host"] == "192.0.2.10"
    assert "secret" not in config.model_dump_json()


def test_object_limit_does_not_resolve_unprojected_targets(monkeypatch):
    import xml.etree.ElementTree as ET

    monkeypatch.setattr(snapshot_objects, "_MAX_OBJECTS", 1)
    root = ET.fromstring("""<root>
      <vms-object id="1" group="true"><type>Network</type><refs>2</refs></vms-object>
      <vms-object id="2" group="false"><type>Network</type></vms-object>
    </root>""")
    config = map_deployment([], "1", "2")
    snapshot_objects.add_snapshot_objects(config, root)
    assert config.snapshot_inventory.network_groups[0].members[0].source_attributes["status"] == "NOT_PROJECTED"
    assert config.source_metadata["vms_object_limits"]["omitted_objects"] == 1


def test_native_service_fields_preserve_icmp_and_unknown_protocols():
    fields, number = snapshot_objects._service_fields(
        {"protocol": "1", "icmp-msg": "8", "icmp-code": "0"})
    assert (fields["protocol"], fields["icmp_type"], fields["icmp_code"], number) == ("icmp", "8", "0", "1")
    fields, number = snapshot_objects._service_fields({"protocol": "253", "port": "-1"})
    assert fields["protocol"] == "253" and fields["port"] is None and number == "253"
    fields, _ = snapshot_objects._service_fields({"protocol": "17", "icmp-msg": "8"})
    assert fields["icmp_type"] is None
