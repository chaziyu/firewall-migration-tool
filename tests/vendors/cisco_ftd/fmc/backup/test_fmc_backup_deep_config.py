from io import BytesIO
from types import SimpleNamespace
import zipfile

from openpyxl import load_workbook

from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import map_deployment
from fwmigrate.vendors.cisco_ftd.fmc.backup.snapshot import add_snapshot_vpn
from fwmigrate.vendors.cisco_ftd.derived import build_ftd_derived_views
from fwmigrate.vendors.cisco_ftd.export.excel import export_ftd_excel
from fwmigrate.vendors.cisco_ftd.web_report import build_ftd_preview


def test_native_policy_settings_and_field_accounting():
    config = map_deployment([
        ("objects", None, "NetworkObject", {"name": "Host", "isGroup": False, "ip": ["192.0.2.1"]}),
        ("objects", None, "FirewallRule", {"uuid": "11111111-1111-4111-8111-111111111111",
         "name": "Rule", "safe_search": "0", "http_hdr_val": "synthetic-secret"}),
        ("policies", None, "FirewallPolicy", {"name": "Policy", "ruleSets": [
            {"rules": ["11111111-1111-4111-8111-111111111111"]}],
         "advanced": {"fileCaptureSizeMax": 100, "detection": {"vlan_agnostic": "true"},
                      "intrusionDefaults": {"ipsPolicy": "22222222-2222-4222-8222-222222222222"},
                      "password": "synthetic-secret"},
         "htmlResponses": {"blockHtml": "<p>synthetic-secret</p>", "blockType": "CUSTOM"},
         "securityIntelligence": {"pseudoRules": [
             {"uuid": "33333333-3333-4333-8333-333333333333", "id": 7, "type": 2},
             {"uuid": "bad"}]}}),
    ], "1", "2")
    policy = config.access_control_policies[0]
    settings = policy.raw_extra["native_policy_settings"]
    assert settings["fileCaptureSizeMax"] == 100
    assert settings["detection"]["vlan_agnostic"] is True
    assert settings["htmlResponses"]["blockHtml_present"] is True
    assert policy.rules[0].raw_extra["native_rule_settings"]["safe_search"] is False
    assert config.security_intelligence_policies[0].raw_extra["pseudo_rules"]["unmapped_count"] == 1
    fields = {row["name"]: row["status"] for row in config.source_metadata["field_accounting"]}
    assert fields["NetworkObject.ip"] == "Extracted"
    assert fields["FirewallRule.http_hdr_val"] == "Excluded"
    assert "synthetic-secret" not in config.model_dump_json()
    result = SimpleNamespace(config=config, derived=build_ftd_derived_views(config),
                             validation=SimpleNamespace(issues=[]))
    preview = build_ftd_preview(result, detail_section="access_control_policies")
    assert preview["rows"][0]["details"]["settings"]["native_policy_settings"] == settings
    output = BytesIO()
    export_ftd_excel(result, output)
    output.seek(0)
    book = load_workbook(output, read_only=True, data_only=True)
    try:
        rows = list(book["Access Control Policies"].values)
        assert "Native Policy Settings" in rows[2]
        assert "fileCaptureSizeMax" in str(rows[3])
    finally:
        book.close()


def test_snapshot_nat64_bindings_stay_in_snapshot_namespace(tmp_path):
    xml = """<vms-policy-data version="3.0">
      <vms-reusable-objects>
        <vms-object id="10"><type>Network</type><name>Source</name><data><networks>
          <address>2001:db8::</address><mask>64</mask></networks></data></vms-object>
        <vms-object id="20"><type>SecurityZone</type><name>Zone</name></vms-object>
        <vms-object id="30"><type>Service</type><data><service-elements>
          <protocol>tcp</protocol><db-dst-port-range>443</db-dst-port-range>
        </service-elements></data></vms-object>
        <vms-object id="40"><type>Network</type><name>First</name></vms-object>
        <vms-object id="40"><type>Network</type><name>Second</name></vms-object>
      </vms-reusable-objects>
      <vms-policy-hierarchy><vms-policy-group id="50" type="PG.PLATFORM.ManualNat64Rule">
        <vms-policy-container><vms-policies><vms-policy id="60">
          <type>ManualNat64Rule</type><src-orig-network-bB>10</src-orig-network-bB>
          <src-trans-network-bB>40</src-trans-network-bB><orig-intf-role>20</orig-intf-role>
          <orig-srv-bB>30</orig-srv-bB><flags>0</flags><password>synthetic-secret</password>
        </vms-policy></vms-policies></vms-policy-container>
      </vms-policy-group></vms-policy-hierarchy>
      <vms-policy-assignments><vms-assignment-src id="50" type="PG.PLATFORM.ManualNat64Rule">
        <vms-assignment-target id="70" type="TARGET.NGFW.L3"/>
      </vms-assignment-src></vms-policy-assignments>
      <vms-policy id="80"><type>SecurityIntelligencePolicy</type><si-rules>
        <index>1</index><action>BLOCK</action><si-nw-id>10</si-nw-id>
      </si-rules></vms-policy>
      <vms-policy id="90"><type>PixF1InterfaceTable</type><hardware-name>Ethernet0</hardware-name>
        <ip-address>192.0.2.1/24</ip-address><net-mask>255.255.255.0</net-mask>
        <map><key>PixF1InterfaceIfName</key><value>inside</value></map>
        <map><key>PixF1InterfaceEnabled</key><value>true</value></map>
        <map><key>PixF1MTU</key><value>1500</value></map>
        <map><key>PixF1InterfaceSecurityZoneId</key><value>20</value></map>
        <map><key>PixF1InterfaceIpAddr</key><value>192.0.2.1</value></map>
        <map><key>password</key><value>synthetic-secret</value></map>
      </vms-policy>
      <vms-policy id="91"><type>PixStaticRouteTable</type>
        <map><key>PixStaticRouteNetwork</key><value>[10, 40]</value></map>
        <map><key>PixStaticRouteMetric</key><value>10</value></map>
        <map><key>PixStaticRouteTunnel</key><value>false</value></map>
        <map><key>PixStaticRouteInterface</key><value>20</value></map>
      </vms-policy>
    </vms-policy-data>"""
    path = tmp_path / "snapshot.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("snapshot.xml", xml)
    config = map_deployment([], "1", "2")
    add_snapshot_vpn(config, path)
    rule, = config.nat_policies[0].unclassified_manual_rules
    assert rule.source_plane == "fmc-backup-vms"
    assert rule.nat_type is None
    assert rule.raw_extra["translation_semantics_verified"] is False
    assert rule.enabled is None and rule.position is None
    assert rule.original_source.value["networks"][0]["mask"] == "64"
    assert rule.translated_source.value["status"] == "AMBIGUOUS"
    assert rule.source_attributes["policy_groups"][0]["targets"][0]["id"] == "70"
    assert rule.raw_extra["bindings"]["orig-srv-bB"]["service_elements"][0]["protocol"] == "tcp"
    assert config.security_intelligence_policies[0].raw_extra["native_si_rules"][0]["action"] == "BLOCK"
    first, ambiguous = config.routes
    assert first.destination.value == "2001:db8::/64"
    assert first.metric == 10 and first.tunneled is False
    assert ambiguous.destination.name is None and ambiguous.destination.value is None
    assert ambiguous.source_attributes["native_route_bindings"]["destination"]["status"] == "AMBIGUOUS"
    preview = build_ftd_preview(SimpleNamespace(config=config, derived=build_ftd_derived_views(config)),
                                detail_section="archived_interface_evidence")
    assert preview["rows"][0]["details"]["ip-address"] == "192.0.2.1"
    assert preview["rows"][0]["details"]["prefix_length"] == 24
    assert preview["rows"][0]["nameif"] == "inside"
    assert preview["rows"][0]["enabled"] is True
    assert preview["rows"][0]["mtu"] == 1500
    assert preview["rows"][0]["details"]["native_interface_fields"]["PixF1InterfaceSecurityZoneId"]["status"] == "RESOLVED"
    assert "synthetic-secret" not in config.model_dump_json()


def test_snapshot_access_rules_are_evidence_not_deployed_policy(tmp_path):
    xml = """<vms-policy-data version="3.0">
      <vms-reusable-objects>
        <vms-object id="10"><type>Network</type><name>Network</name><data>
          <networks><address>192.0.2.0</address><mask>24</mask></networks></data></vms-object>
        <vms-object id="20"><type>SecurityZone</type><name>Zone</name></vms-object>
      </vms-reusable-objects>
      <vms-policy-hierarchy><vms-policy-group id="30" name="Policy" type="PG.FIREWALL.NGFWAccessControlPolicy">
        <vms-policy-container><vms-policies>
          <vms-policy id="40" enabled="false" order-id="5"><type>UnifiedNGFWRule</type>
            <rule-name>Rule</rule-name><condition rule-action="3" match="true"><sources>10</sources><sources>-1</sources>
              <applications>A|123</applications><applications>synthetic-secret</applications></condition><from-zones>20</from-zones>
            <extension log-begin="false" log-end="true" syslog-config="12"/>
            <actions><ips-profile>-2</ips-profile></actions><password>synthetic-secret</password>
          </vms-policy>
        </vms-policies></vms-policy-container>
      </vms-policy-group></vms-policy-hierarchy>
    </vms-policy-data>"""
    path = tmp_path / "snapshot.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("snapshot.xml", xml)
    config = map_deployment([], "1", "2")
    add_snapshot_vpn(config, path)
    assert not config.access_control_policies
    item, = config.native_resources
    assert item.source_attributes["policy_groups"][0]["group_name"] == "Policy"
    assert item.raw_extra["enabled"] is False
    assert item.raw_extra["native_action_code"] == "3"
    assert item.raw_extra["native_logging"] == {"log-begin": False, "log-end": True, "syslog-config": "12"}
    assert item.raw_extra["action_semantics_verified"] is False
    assert item.raw_extra["ips_profile"] == "-2"
    bindings = item.raw_extra["native_bindings"]
    assert bindings["condition/sources"]["entries"][0]["networks"][0]["mask"] == "24"
    assert bindings["condition/sources"]["entries"][1]["status"] == "UNVERIFIED_CODE"
    assert bindings["from-zones"]["entries"][0]["name"] == "Zone"
    assert bindings["condition/applications"]["entries"] == [
        {"native_type_code": "A", "native_id": "123", "status": "UNVERIFIED_CODE"},
        {"status": "UNVERIFIED_FORMAT"},
    ]
    assert "synthetic-secret" not in config.model_dump_json()
    result = SimpleNamespace(config=config, derived=build_ftd_derived_views(config),
                             validation=SimpleNamespace(issues=[]))
    preview = build_ftd_preview(result, detail_section="archived_acl_evidence")
    assert preview["rows"][0]["status"] == "VMS EVIDENCE"
    assert preview["rows"][0]["native_action_code"] == "3"
    output = BytesIO()
    export_ftd_excel(result, output)
    output.seek(0)
    book = load_workbook(output, read_only=True, data_only=True)
    try:
        assert any("VMSAccessControlRule" in str(row) for row in book["Native Sources"].values)
    finally:
        book.close()


def test_snapshot_ipv4_pool_family_matches_validation(tmp_path):
    from fwmigrate.vendors.cisco_ftd.validation import validate_ftd_config

    xml = """<vms-policy-data version="3.0"><vms-reusable-objects>
      <vms-object id="10"><type>PoolObjectIPv4</type><name>Pool</name><data>
        <address>192.0.2.10-192.0.2.20</address><mask>24</mask>
      </data></vms-object></vms-reusable-objects></vms-policy-data>"""
    path = tmp_path / "snapshot.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("snapshot.xml", xml)
    config = map_deployment([], "1", "2")
    add_snapshot_vpn(config, path)
    assert config.address_pools[0].address_family == "IPv4"
    derived = build_ftd_derived_views(config)
    issues = validate_ftd_config(config, derived).issues
    assert not any(issue.category == "invalid-ra-address-pool" for issue in issues)
def test_nat_native_literals_preserve_empty_and_reject_unverified_values():
    import xml.etree.ElementTree as ET

    from fwmigrate.vendors.cisco_ftd.fmc.backup.snapshot_config import _nat_native_literals

    node = ET.fromstring(
        "<rule><orig-intf>any</orig-intf><trans-intf>unknown</trans-intf>"
        "<src-trans-iPAddr> </src-trans-iPAddr></rule>"
    )
    assert _nat_native_literals(node) == {
        "orig-intf": {"status": "NATIVE_LITERAL", "value": "any"},
        "trans-intf": {"status": "UNVERIFIED_FORMAT"},
        "src-trans-iPAddr": {"status": "EMPTY"},
    }
    node.find("src-trans-iPAddr").text = "2001:db8::1"
    assert _nat_native_literals(node)["src-trans-iPAddr"]["value"] == "2001:db8::1"
    node.find("src-trans-iPAddr").text = "fe80::1%hidden-marker"
    assert _nat_native_literals(node)["src-trans-iPAddr"] == {"status": "UNVERIFIED_FORMAT"}
