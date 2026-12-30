import xml.etree.ElementTree as ET


from scripts.diagnostics.inspect_fmc_manager_schema import schema_dispositions
from scripts.diagnostics.inspect_fmc_selector_encodings import encoding_matrix
from fwmigrate.vendors.cisco_ftd.derived.acl_selectors import _literal_comparison
from fwmigrate.vendors.cisco_ftd.derived.nat_evidence import build_nat_evidence
from fwmigrate.vendors.cisco_ftd.fmc.backup.collection_evidence import archived_collection_parts
from fwmigrate.vendors.cisco_ftd.fmc.backup.device_crosswalk import device_ownership_crosswalk
from fwmigrate.vendors.cisco_ftd.fmc.backup.selector_literals import decode_selector_literal, selector_literal_shapes
from fwmigrate.vendors.cisco_ftd.fmc.backup.snapshot.adapter import _inspection_group_evidence
from fwmigrate.vendors.cisco_ftd.fmc.backup.snapshot.vpn_settings import project_ike_policy, project_vpn_setting
from fwmigrate.vendors.cisco_ftd.model import (
    CiscoFTDAutoNATRule, CiscoFTDConfig, CiscoFTDManualNATRule, CiscoFTDNetworkAddress, CiscoFTDNATPolicy,
    CiscoFTDReference,
)


def test_selector_literals_require_independent_shape_evidence():
    obj = ET.fromstring("""<vms-object><data><service-elements><protocol>6</protocol>
        <db-dst-port-range>443</db-dst-port-range></service-elements></data></vms-object>""")
    shapes = selector_literal_shapes({("1", "Service"): [obj]})
    assert decode_selector_literal("condition/destination-ports", "6/443", shapes)["corroboration"] == "SAME_VALUE"
    assert decode_selector_literal("condition/source-ports", "6/80", shapes)["literal"]["port"] == 80
    assert decode_selector_literal("condition/destination-ports", "17/443", shapes) is None
    assert decode_selector_literal("condition/destination-ports", "6/65536", shapes) is None
    assert decode_selector_literal("condition/urls", "x" * 300, shapes) == {"status": "UNVERIFIED_OPAQUE"}
    assert decode_selector_literal("condition/applications", "a|123", shapes) is None


def test_fqdn_selector_requires_exact_native_format_and_value():
    obj = ET.fromstring("""<vms-object><data><networks><format>fqdn</format>
        <address>host.example.test</address></networks></data></vms-object>""")
    shapes = selector_literal_shapes({("1", "Network"): [obj]})
    assert decode_selector_literal("condition/sources", "host.example.test", shapes)["literal"]["type"] == "FQDN"
    assert decode_selector_literal("condition/urls", "host.example.test", shapes) is None
    assert decode_selector_literal("condition/sources", "*.example.test", shapes) is None


def test_network_selector_literals_require_observed_family_and_valid_prefix():
    obj = ET.fromstring("""<vms-object><data><networks><format>ipv4</format>
        <address>192.0.2.1</address><mask>32</mask></networks></data></vms-object>""")
    shapes = selector_literal_shapes({("1", "Network"): [obj]})
    assert decode_selector_literal("condition/destinations", "198.51.100.1", shapes)["literal"] == {
        "type": "Host", "value": "198.51.100.1"}
    assert decode_selector_literal("condition/sources", "192.0.2.0/24", shapes)["literal"]["type"] == "Network"
    assert decode_selector_literal("condition/sources", "192.0.2.1/24", shapes) is None
    assert decode_selector_literal("condition/sources", "2001:db8::1", shapes) is None


def test_literal_comparison_uses_only_direct_scoped_references():
    from collections import defaultdict

    rule = type("Rule", (), {"source_context": "revision", "domain_id": "a", "source_networks": [
        CiscoFTDReference(source_id="one"), CiscoFTDReference(source_id="two")]})()
    addresses = defaultdict(list)
    addresses["revision", "one"].append(CiscoFTDNetworkAddress(
        source_plane="fmc-backup", source_id="one", domain_id="a", value="192.0.2.1"))
    addresses["revision", "two"].append(CiscoFTDNetworkAddress(
        source_plane="fmc-backup", source_id="two", domain_id="b", value="192.0.2.1"))
    binding = {"entries": [{"literal": {"type": "Host", "value": "192.0.2.1"}}]}
    assert _literal_comparison(rule, "source_networks", binding, addresses) == [
        {"status": "VALUE_CANDIDATE", "reference_ids": ["one"]}]


def test_inspection_group_evidence_is_explicit_and_unverified():
    root = ET.fromstring("""<root><vms-policy-hierarchy><vms-policy-group id="1" type="group">
      <vms-policy-container><vms-policies><vms-policy id="2"><type>SSLPolicySettings</type>
      </vms-policy></vms-policies></vms-policy-container></vms-policy-group></vms-policy-hierarchy>
      <vms-policy-assignments><vms-assignment-src id="1" type="group">
      <vms-assignment-target id="3" type="TARGET.NGFW.L3" /></vms-assignment-src>
      </vms-policy-assignments></root>""")
    node = next(root.iter("vms-policy"))
    row = _inspection_group_evidence(root)[id(node)][0]
    assert row["targets"] == [{"id": "3", "type": "TARGET.NGFW.L3"}]
    assert row["effective_assignment_verified"] is False


def test_selector_matrix_counts_occurrences_and_unique_encodings():
    root = ET.fromstring("""<root><vms-policy><type>UnifiedNGFWRule</type><condition>
      <applications>a|123</applications><applications>a|123</applications>
      </condition></vms-policy></root>""")
    assert encoding_matrix(root) == [{"field": "condition/applications", "shape": "COMPACT_TYPE_ID",
        "status": "UNVERIFIED", "occurrences": 2, "unique_encodings": 1}]


def test_schema_dispositions_preserve_limits_and_hide_unknown_names():
    result = schema_dispositions({"tables": {"sensor": {"status": "schema_candidate", "columns": [
        {"name": "id", "type": "INT"}]}, "private_unknown": {"status": "header_not_observed"}}})
    assert len(result["rows"]) == 2
    assert result["unique_signatures"] == 1
    assert "private_unknown" not in str(result)
    assert {row["classification"] for row in result["rows"]} == {
        "CONFIGURATION_CANDIDATE", "UNREADABLE_OR_LIMITED"}


def test_ike_and_ipsec_typed_values_keep_unknown_enums_raw():
    base = {"source_plane": "fmc-backup-vms", "source_id": "1", "source_attributes": {},
            "raw_extra": {"priority": "10", "lifetime": "86400", "dh-grp-list": ["14", "19"],
                          "encryption-list": ["AES_256"], "integrity-list": ["3"]}}
    ike = project_ike_policy(base)
    assert (ike.priority, ike.lifetime_in_seconds, ike.diffie_hellman_groups) == (10, 86400, [14, 19])
    assert ike.integrity_algorithms is None and ike.raw_extra["integrity-list"] == ["3"]
    config = CiscoFTDConfig()
    fields = {**base, "raw_extra": {"pfs": "false", "rri": "true", "life-time-seconds": "3600"}}
    assert project_vpn_setting(config, "IPSecProposalBase", fields,
                               parent={"source_id": "p", "name": "p"}, s2s=True, ra=False)
    item = config.s2s_ipsec_settings[0]
    assert (item.pfs_enabled, item.enable_rri, item.lifetime_seconds) == (False, True, 3600)
    assert not project_vpn_setting(config, "IPSecProposalBase", fields, parent={}, s2s=True, ra=False)


def test_ra_settings_preserve_false_and_reject_invalid_numbers():
    config = CiscoFTDConfig()
    fields = {"source_plane": "fmc-backup-vms", "source_attributes": {}, "raw_extra": {
        "use-iKE": "true", "ike-keepalive-retry": "bad", "enable-default-route": "false",
        "ipsec-lifetime-in-sec": "3600"}}
    assert project_vpn_setting(config, "IPSecSettings", fields, parent={"source_id": "p", "name": "p"},
                               s2s=False, ra=True)
    item = config.ra_vpn_ipsec_settings[0]
    assert item.ikev2_settings == {"use-iKE": True}
    assert item.ipsec_settings == {"ipsec-lifetime-in-sec": 3600, "enable-default-route": False}


def test_device_crosswalk_keeps_conflicts_and_manager_scope():
    evidence = {"device_records": [{"device_uuid": "a", "policy_source_id": "p"}],
                "interface_records": [{"device_uuid": "b", "source_id": "i", "domain_uuid": "d"}],
                "ha_records": [{"primary_uuid": "a", "secondary_uuids": ["b"]}]}
    rows = device_ownership_crosswalk(evidence, {"a": {}}, [{"table": "device_policy_ref", "device_uuid": "a"}])
    assert [row["status"] for row in rows] == ["POLICY_ONLY", "INTERFACE_ONLY"]
    assert rows[0]["manager_sensor_observed"] and not rows[1]["revision_applicability_verified"]
    assert rows[1]["interfaces"][0]["domain_uuid"] == "d"


def test_device_policy_ha_links_preserve_missing_and_ambiguous_records():
    evidence = {
        "device_records": [
            {"device_uuid": "a", "policy_source_id": "p1", "ha_record_uuid": "h1"},
            {"device_uuid": "a", "policy_source_id": "p2", "ha_record_uuid": "h2"},
            {"device_uuid": "b", "policy_source_id": "p3", "ha_record_uuid": "missing"},
        ],
        "ha_records": [
            {"source_id": "h1", "primary_uuid": "a", "secondary_uuids": ["b"]},
            {"source_id": "h2", "primary_uuid": "a"},
            {"source_id": "h2", "primary_uuid": "b"},
        ],
    }
    rows = device_ownership_crosswalk(evidence, {}, [])
    links = rows[0]["policy_ha_candidates"]
    assert links[0]["membership_candidates"] == ["PRIMARY"]
    assert links[1]["status"] == "HA_RECORD_AMBIGUOUS"
    assert links[1]["membership_candidates"] == []
    assert rows[1]["policy_ha_candidates"][0]["status"] == "HA_RECORD_NOT_OBSERVED"
    assert not links[0]["live_state_verified"]


def test_nat_candidates_require_four_explicit_operands_and_keep_duplicates():
    names = ("src-orig-network-bB", "src-trans-network-bB", "dest-orig-network-bB", "dest-trans-network-bB")
    values = ("192.0.2.1", "192.0.2.2", "198.51.100.1", "198.51.100.2")
    bindings = {key: {"status": "RESOLVED", "networks": [{"address": value, "mask": "32"}]}
                for key, value in zip(names, values)}
    vms = [CiscoFTDManualNATRule(source_plane="fmc-backup-vms", source_id=str(i), raw_extra={"bindings": bindings})
           for i in (1, 2)]
    refs = [CiscoFTDReference(value=v, source_type="lina-literal") for v in values]
    lina = CiscoFTDManualNATRule(source_plane="fmc-backup-lina", source_attributes={"source_line_number": 9},
        original_source=refs[0], translated_source=refs[1], original_destination=refs[2], translated_destination=refs[3])
    cfg = CiscoFTDConfig(source_plane="fmc-backup", nat_policies=[CiscoFTDNATPolicy(
        source_plane="fmc-backup-vms", unclassified_manual_rules=vms, manual_rules_before_auto=[lina])])
    result = build_nat_evidence(cfg)
    assert result["vms"]["1"]["status"] == "AMBIGUOUS_OPERANDS"
    assert result["lina"][9]["other_candidates"] == ["1", "2"]
    assert not result["lina"][9]["order_verified"]


def test_nat_name_evidence_does_not_cross_archive_domain_scope():
    values = ("192.0.2.1", "192.0.2.2", "198.51.100.1", "198.51.100.2")
    bindings = {
        key: {"status": "RESOLVED", "networks": [{"address": value, "mask": "32"}]}
        for key, value in zip(
            ("src-orig-network-bB", "src-trans-network-bB", "dest-orig-network-bB", "dest-trans-network-bB"),
            values,
        )
    }
    vms = CiscoFTDManualNATRule(source_plane="fmc-backup-vms", source_id="vms-1",
                                raw_extra={"bindings": bindings})
    refs = [CiscoFTDReference(value=value, source_type="lina-literal") for value in values]
    refs[0] = CiscoFTDReference(name="Shared", source_id="address-b")
    lina = CiscoFTDManualNATRule(
        source_plane="fmc-backup-lina",
        source_context="archive:1/revision:2",
        domain_id="domain-a",
        source_attributes={"source_line_number": 19},
        original_source=refs[0],
        translated_source=refs[1],
        original_destination=refs[2],
        translated_destination=refs[3],
    )
    address = CiscoFTDNetworkAddress(
        source_plane="fmc-backup-lina",
        source_context="archive:1/revision:2",
        domain_id="domain-b",
        source_id="address-b",
        name="Shared",
        value=values[0],
    )
    config = CiscoFTDConfig(
        source_plane="fmc-backup",
        network_addresses=[address],
        nat_policies=[CiscoFTDNATPolicy(
            source_plane="fmc-backup-vms",
            unclassified_manual_rules=[vms],
            manual_rules_before_auto=[lina],
        )],
    )

    result = build_nat_evidence(config)

    assert result["lina"][19]["status"] == "OPERANDS_UNVERIFIED"
    assert "original_source" in result["lina"][19]["unverified_fields"]


def test_archive_collection_evidence_never_claims_completeness():
    cfg = CiscoFTDConfig(source_plane="fmc-backup", source_metadata={"deployment_accounting": {"a": {"rows": 3}}})
    parts = archived_collection_parts(cfg)
    assert parts[0]["count"] == 3
    assert all(not part["complete"] for part in parts)


def test_lina_object_nat_is_accounted_for_without_inventing_destination():
    rule = CiscoFTDAutoNATRule(
        source_plane="fmc-backup-lina", source_attributes={"source_line_number": 7},
        original_network=CiscoFTDReference(value="192.0.2.1", source_type="lina-literal"),
        translated_network=CiscoFTDReference(value="192.0.2.2", source_type="lina-literal"))
    config = CiscoFTDConfig(source_plane="fmc-backup", nat_policies=[
        CiscoFTDNATPolicy(source_plane="fmc-backup-lina", auto_rules=[rule])])
    evidence = build_nat_evidence(config)["lina"][7]
    assert evidence["status"] == "AUTO_SECTION_UNVERIFIED"
    assert evidence["source_pair_observed"] == {"original": True, "translated": True}
    assert not evidence["translation_verified"] and not evidence["order_verified"]
