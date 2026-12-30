from types import SimpleNamespace
import zipfile

from fwmigrate.vendors.cisco_ftd.derived import build_ftd_derived_views
from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import map_deployment
from fwmigrate.vendors.cisco_ftd.fmc.backup.snapshot.adapter import add_snapshot_vpn
from fwmigrate.vendors.cisco_ftd.web_report import build_ftd_preview


def test_platform_and_policy_settings_preserve_only_allowlisted_evidence(tmp_path):
    xml = """<vms-policy-data version="3.0"><vms-reusable-objects>
      <vms-object id="1"><type>NGFWIdentityPolicy</type><name>Identity</name></vms-object>
      <vms-object id="2"><type>InterfaceRole</type><name>Inside</name></vms-object>
    </vms-reusable-objects><vms-policy-hierarchy>
      <vms-policy-group id="3" type="PG.FIREWALL.NGFWAccessControlPolicy">
      <vms-policy-container><vms-policies>
        <vms-policy id="4" identity-policy="1"><type>IdentityPolicySettings</type></vms-policy>
        <vms-policy id="5"><type>FTDDnsDomainLookupInterface</type><value>[2, 99]</value></vms-policy>
        <vms-policy id="6"><type>PixLoggingSetupEnableLogging</type><value>true</value></vms-policy>
        <vms-policy id="7"><type>PixLoggingFiltersTable</type>
          <map><key>password</key><value>synthetic-secret</value></map></vms-policy>
        <vms-policy id="8" enabled="true" bidirectional="false"><type>PrefilterRule</type>
          <condition><destinations>99</destinations></condition></vms-policy>
        <vms-policy id="9"><type>PixFailoverSharedKey</type><value>synthetic-secret</value></vms-policy>
        <vms-policy id="10"><type>PixSnmpManagementStationTable</type>
          <map><key>PixSnmpManagementStationIpAddr</key><value>192.0.2.10</value></map>
          <map><key>PixSnmpManagementStationUdpPort</key><value>161</value></map>
          <map><key>PixSnmpManagementStationCommStr</key><value>synthetic-secret</value></map>
        </vms-policy>
        <vms-policy id="11"><type>PixSyslogSetupMessageTable</type>
          <map><key>PixSyslogMsgID</key><value>12345</value></map>
          <map><key>PixSyslogMsgID</key><value>54321</value></map>
          <map><key>PixSyslogMsgSuppressed</key><value>false</value></map>
        </vms-policy>
      </vms-policies></vms-policy-container></vms-policy-group>
    </vms-policy-hierarchy></vms-policy-data>"""
    path = tmp_path / "snapshot.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("snapshot.xml", xml)
    config = map_deployment([], "1", "2")
    add_snapshot_vpn(config, path)
    by_type = {r.source_attributes["native_type"]: r for r in config.native_resources}
    assert by_type["IdentityPolicySettings"].raw_extra["native_bindings"]["identity-policy"]["status"] == "RESOLVED"
    interfaces = by_type["FTDDnsDomainLookupInterface"].raw_extra["interfaces"]
    assert [r["status"] for r in interfaces] == ["RESOLVED", "UNRESOLVED"]
    assert by_type["PixLoggingSetupEnableLogging"].raw_extra["value"] == "true"
    assert by_type["PixLoggingSetupEnableLogging"].raw_extra["typed_value"] is True
    assert by_type["PixLoggingFiltersTable"].raw_extra["status"] == "UNVERIFIED_TABLE"
    assert by_type["PrefilterRule"].raw_extra["bidirectional"] is False
    assert "PixFailoverSharedKey" not in by_type
    assert by_type["PixSnmpManagementStationTable"].raw_extra["fields"] == {
        "PixSnmpManagementStationIpAddr": "192.0.2.10", "PixSnmpManagementStationUdpPort": "161"}
    assert by_type["PixSnmpManagementStationTable"].raw_extra["typed_fields"]["PixSnmpManagementStationUdpPort"] == 161
    assert by_type["PixSyslogSetupMessageTable"].raw_extra["fields"] == {"PixSyslogMsgSuppressed": "false"}
    assert "synthetic-secret" not in config.model_dump_json()
    result = SimpleNamespace(config=config, derived=build_ftd_derived_views(config))
    rows = build_ftd_preview(result, detail_section="archived_platform_evidence")["rows"]
    assert len(rows) == 5
