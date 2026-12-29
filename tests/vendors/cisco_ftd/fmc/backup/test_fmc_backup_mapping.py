from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import map_deployment


def test_count_only_unsupported_types_are_reconciled():
    config = map_deployment([], "1", "2", deployment_accounting={
        "objects": {"type_counts": {"Other": 4}},
        "policies": {"type_counts": {"NetworkDiscovery": 1}},
    })
    counts = config.source_metadata["record_accounting"]
    assert counts["Other"]["unsupported"] == 4
    assert counts["NetworkDiscovery"]["reasons"] == {"type_not_mapped": 1}


A = "11111111-1111-4111-8111-111111111111"
B = "22222222-2222-4222-8222-222222222222"
C = "33333333-3333-4333-8333-333333333333"
D = "44444444-4444-4444-8444-444444444444"


def test_zone_type_and_realm_visibility_remain_native_evidence():
    from fwmigrate.vendors.cisco_ftd.web_report.shared import _typed_rows

    config = map_deployment([
        ("objects", A, "SecurityZone", {"uuid": A, "name": "Inside", "interfaceGroup": False,
                                       "interfaces": [], "type": "routed"}),
        ("objects", B, "IdentityRealm", {"uuid": B, "name": "Directory", "type": "AD",
                                        "enabled": 1, "hidden": 0}),
        ("objects", C, "SecurityZone", {"uuid": C, "name": "Invalid type", "interfaceGroup": False,
                                       "interfaces": [], "type": "<unverified>"}),
    ], "1", "2")
    assert config.security_zones[0].zone_type == "routed"
    assert config.security_zones[1].zone_type is None
    assert config.realms[0].enabled is True
    assert config.realms[0].hidden is False
    zones = list(_typed_rows(config, "security_zones"))
    realms = list(_typed_rows(config, "realms"))
    assert zones[0]["zone_type"] == "routed"
    assert realms[0]["hidden"] is False
    outcomes = {row["name"]: row["status"] for row in config.source_metadata["field_accounting"]}
    assert outcomes["SecurityZone.type"] == "Unverified"
    assert outcomes["IdentityRealm.hidden"] == "Extracted"


def test_zone_type_is_in_backup_workbook(tmp_path):
    from types import SimpleNamespace

    from openpyxl import load_workbook

    from fwmigrate.vendors.cisco_ftd.export.excel import export_ftd_excel

    config = map_deployment([
        ("objects", A, "SecurityZone", {"uuid": A, "name": "Inside", "interfaceGroup": False,
                                       "interfaces": [], "type": "routed"}),
    ], "1", "2")
    output = tmp_path / "zones.xlsx"
    export_ftd_excel(SimpleNamespace(config=config, validation=SimpleNamespace(issues=[])), output)
    workbook = load_workbook(output, read_only=True)
    try:
        rows = list(workbook["Zones"].values)
        header_index = next(i for i, row in enumerate(rows) if "Native Zone Type" in row)
        assert rows[header_index + 1][rows[header_index].index("Native Zone Type")] == "routed"
    finally:
        workbook.close()


def test_prefilter_and_variable_native_flags_are_preserved():
    config = map_deployment([
        ("policies", A, "PrefilterPolicy", {"uuid": A, "name": "Policy", "description": "Tunnel policy",
                                             "ruleSets": [{"rules": [B]}]}),
        ("objects", B, "PrefilterRule", {"uuid": B, "name": "Rule", "biDirectional": "0",
                                          "generateMirrorRule": "0"}),
        ("objects", C, "VariableSet", {"uuid": C, "name": "Variables", "is_deletable": 0}),
        ("objects", D, "CloudCategory", {"uuid": D, "name": "Category", "mnemonic": "Example",
            "state": "active", "deleted": False, "to_be_deleted": False, "newly_added": 0}),
    ], "1", "2")
    assert config.prefilter_policies[0].raw_extra["description"] == "Tunnel policy"
    assert config.prefilter_rules[0].raw_extra["native_rule_settings"] == {
        "biDirectional": False, "generateMirrorRule": False}
    assert config.variable_sets[0].source_attributes["is_deletable"] is False
    assert config.url_categories[0].source_attributes["newly_added"] is False
    outcomes = {row["name"]: row["status"] for row in config.source_metadata["field_accounting"]}
    assert outcomes["PrefilterPolicy.description"] == "Extracted"
    assert outcomes["PrefilterRule.biDirectional"] == "Extracted"
    assert outcomes["VariableSet.is_deletable"] == "Extracted"
    assert outcomes["CloudCategory.newly_added"] == "Validation only"


def test_prefilter_export_keeps_unassigned_rule_settings():
    from fwmigrate.vendors.cisco_ftd.export.excel import _inspection_rows

    config = map_deployment([
        ("policies", A, "PrefilterPolicy", {"uuid": A, "name": "Policy", "ruleSets": [{"rules": [B]}]}),
        ("objects", B, "PrefilterRule", {"uuid": B, "name": "Linked", "biDirectional": "1"}),
        ("objects", C, "PrefilterRule", {"uuid": C, "name": "Unassigned", "generateMirrorRule": "0"}),
    ], "1", "2")
    rows = [row for row in _inspection_rows(config) if row[0] == "Prefilter"]
    linked = next(row for row in rows if row[4] == B)
    unassigned = next(row for row in rows if row[4] == C)
    assert linked[12]["rule"]["native_rule_settings"]["biDirectional"] is True
    assert unassigned[5] == "UNASSIGNED"
    assert unassigned[12]["rule"]["native_rule_settings"]["generateMirrorRule"] is False


def test_ha_policy_and_domain_parent_candidates_remain_archived():
    config = map_deployment([
        ("policies", A, "NGFWPolicy", {"uuid": A, "name": "Device policy", "deviceUuid": B}),
        ("objects", C, "NGFWHA", {"uuid": C, "name": "HA", "primary_device": B,
          "secondary_devices": [], "size": 2, "bootstrap_complete": 1,
          "policy_ref": {B: {"uuid": A}, D: {"uuid": A}}}),
        ("objects", A, "Domain", {"uuid": A, "name": "Root", "qualified_name": "Root"}),
        ("objects", D, "Domain", {"uuid": D, "name": "Child", "parent_domain": A,
                                  "qualified_name": "Root/Child"}),
    ], "1", "2")
    evidence = config.source_metadata["archived_device_evidence"]
    ha = evidence["ha_records"][0]
    assert (ha["size"], ha["bootstrap_complete"], ha["state"]) == (2, 1, "ARCHIVED_UNVERIFIED")
    refs = ha["policy_ref"]["entries"]
    assert refs[0]["identity_candidates"]["status"] == "PAIR_ID_CANDIDATE"
    assert refs[1]["identity_candidates"]["status"] == "UNVERIFIED"
    child = next(row for row in evidence["domain_records"] if row["source_id"] == D)
    assert child["parent_candidate"]["status"] == "ID_CANDIDATE"
    assert child["parent_candidate"]["name"] == "Root"
    outcomes = {row["name"]: row["status"] for row in config.source_metadata["field_accounting"]}
    assert outcomes["NGFWHA.policy_ref"] == "Partial"
    assert outcomes["Domain.parent_domain"] == "Extracted"


def test_partial_mapping_keeps_policy_order_and_unknown_selectors():
    rows = [
        ("objects", b"opaque", "NetworkObject", {"uuid": A, "name": "Host", "isGroup": "false", "ip": ["192.0.2.1"]}),
        ("objects", b"opaque", "FirewallRule", {"uuid": B, "name": "First", "disabled": "false",
         "action": "ALLOW", "sourceNetworks": {"objects": [A], "literals": []}, "services": {"objects": []}}),
        ("objects", b"opaque", "FirewallRule", {"uuid": C, "name": "Second", "disabled": "true", "action": "BLOCK"}),
        ("policies", b"opaque", "FirewallPolicy", {"uuid": D, "name": "Policy", "ruleSets": [{"name": "Rules", "rules": [C, B]}]}),
    ]
    config = map_deployment(rows, "1", "260")
    assert config.source_plane == "fmc-backup"
    assert config.collection_metadata.status == "PARTIAL"
    assert config.network_addresses[0].source_id == A
    assert config.network_addresses[0].value == "192.0.2.1"
    rules = config.access_control_policies[0].rules
    assert [rule.source_id for rule in rules] == [C, B]
    assert [rule.position for rule in rules] == [1, 2]
    assert rules[0].enabled is False
    assert rules[1].source_networks[0].source_id == A
    assert rules[1].destination_ports is None
    assert config.source_metadata["configuration_state"] == "ARCHIVED_UNVERIFIED"


def test_missing_rule_and_unknown_group_not_fabricated():
    rows = [
        ("objects", b"opaque", "NetworkObject", {"uuid": A, "name": "Unknown", "isGroup": "unknown", "ip": ["192.0.2.1"]}),
        ("policies", b"opaque", "FirewallPolicy", {"uuid": D, "name": "Policy", "ruleSets": [{"rules": [B]}]}),
    ]
    config = map_deployment(rows, "1", "1")
    assert not config.network_addresses
    assert not config.network_groups
    assert config.access_control_policies[0].rules == []
    assert config.source_metadata["mapping_issues"]["unresolved_ordered_rule"] == 1
    assert config.source_metadata["mapping_issues"]["unmapped_NetworkObject"] == 1



def test_archived_device_and_ha_are_evidence_not_live_state():
    config = map_deployment([
        ("policies", b"opaque", "NGFWPolicy", {"uuid": A, "name": "Device policy", "deviceUuid": B}),
        ("objects", b"opaque", "NGFWInterface", {"uuid": C, "name": "outside", "deviceUuid": B}),
        ("policies", b"opaque", "NGFWHA", {"uuid": D, "name": "HA", "primary_device": B, "secondary_devices": [C]}),
    ], "1", "260")
    evidence = config.source_metadata["archived_device_evidence"]
    assert evidence["device_uuid_candidate"] == B
    assert evidence["identity_status"] == "CANDIDATE"
    assert evidence["ha_records"][0]["secondary_uuids"] == [C]
    assert evidence["ha_records"][0]["state"] == "ARCHIVED_UNVERIFIED"
    assert config.source_metadata["configuration_state"] == "ARCHIVED_UNVERIFIED"
    assert config.source_metadata["coverage"]["ha"]["status"] == "PARTIAL"


def test_conflicting_device_ids_do_not_establish_identity():
    config = map_deployment([
        ("policies", A, "NGFWPolicy", {"uuid": A, "name": "Device policy", "deviceUuid": B}),
        ("objects", C, "NGFWInterface", {"uuid": C, "name": "outside", "deviceUuid": D}),
        ("objects", A, "NetworkObject", {"uuid": B, "name": "conflict", "isGroup": "false", "ip": ["192.0.2.1"]}),
    ], "1", "260")
    assert config.source_metadata["archived_device_evidence"]["device_uuid_candidate"] is None
    assert config.source_metadata["archived_device_evidence"]["issues"]["policy_interface_device_mismatch"] == 1
    assert not config.network_addresses


def test_policy_device_remains_candidate_when_corroborated_among_other_interfaces():
    config = map_deployment([
        ("policies", A, "NGFWPolicy", {"name": "Policy", "deviceUuid": B}),
        ("objects", C, "NGFWInterface", {"name": "inside", "deviceUuid": B}),
        ("objects", D, "NGFWInterface", {"name": "other", "deviceUuid": A}),
    ], "1", "260")
    evidence = config.source_metadata["archived_device_evidence"]
    assert evidence["device_uuid_candidate"] == B
    assert evidence["identity_status"] == "CANDIDATE_WITH_INTERFACE_CONFLICT"
    assert evidence["issues"]["policy_interface_device_mismatch"] == 1


def test_multiple_policy_device_ids_remain_ambiguous():
    config = map_deployment([
        ("policies", A, "NGFWPolicy", {"name": "Policy A", "deviceUuid": B}),
        ("policies", C, "NGFWPolicy", {"name": "Policy B", "deviceUuid": D}),
    ], "1", "260")
    evidence = config.source_metadata["archived_device_evidence"]
    assert evidence["device_uuid_candidate"] is None
    assert evidence["identity_status"] == "UNVERIFIED"
    assert evidence["issues"]["multiple_policy_devices"] == 1



def test_backup_derived_coverage_is_never_complete_or_known_empty():
    from fwmigrate.vendors.cisco_ftd.derived import build_ftd_derived_views

    config = map_deployment([], "1", "2")
    coverage = build_ftd_derived_views(config).source_plane_completeness
    assert coverage["network_objects"] == "partial"
    assert coverage["nat"] == "unknown"
    assert all(state not in {"present", "known-empty"} for state in coverage.values())



def test_native_ip_with_fqdn_id_is_partial_literal_evidence():
    config = map_deployment([
        ("objects", A, "NetworkObject", {"uuid": A, "name": "literal", "isGroup": "false",
         "ip": ["192.0.2.1"], "fqdnId": 0}),
    ], "1", "2")
    assert config.network_addresses[0].value == "192.0.2.1"
    assert config.network_addresses[0].source_attributes["fqdn_reference_unverified"]
    assert config.collection_metadata.status == "PARTIAL"



def test_database_local_uuid_encoding_requires_multiple_matching_anchors():
    from uuid import UUID
    from fwmigrate.collection.cisco_ftd.fmc.backup.deployment import infer_uuid_encoding

    one = UUID("12345678-1234-4123-8123-123456789abc")
    two = UUID("87654321-4321-4432-8432-abcdef123456")
    assert infer_uuid_encoding([(one.bytes, str(one)), (two.bytes, str(two))]) == "network"
    assert infer_uuid_encoding([(one.bytes_le, str(one)), (two.bytes_le, str(two))]) == "little"
    assert infer_uuid_encoding([(one.bytes, str(one))]) is None
    assert infer_uuid_encoding([(one.bytes, str(one)), (two.bytes_le, str(two))]) is None


def test_binary_rule_identity_can_be_recovered_from_verified_database_encoding(tmp_path):
    import json
    import sqlite3
    from uuid import UUID
    from fwmigrate.collection.cisco_ftd.fmc.backup.deployment import deployment_records

    first = "12345678-1234-4123-8123-123456789abc"
    second = "87654321-4321-4432-8432-abcdef123456"
    with sqlite3.connect(tmp_path / "fixture.db") as connection:
        for table in ("objects", "policies"):
            connection.execute(f"CREATE TABLE {table}(uuid BLOB, name TEXT, type TEXT, data TEXT)")
        for uid in (first, second):
            connection.execute("INSERT INTO objects VALUES (?, ?, ?, ?)", (
                UUID(uid).bytes, uid, "NetworkObject",
                json.dumps({"uuid": uid, "name": "Host", "isGroup": "false", "ip": ["192.0.2.1"]}),
            ))
        connection.execute("INSERT INTO objects VALUES (?, ?, ?, ?)", (
            UUID(B).bytes, "rule", "FirewallRule", json.dumps({"name": "rule", "action": "ALLOW"}),
        ))
        connection.execute("INSERT INTO policies VALUES (?, ?, ?, ?)", (
            UUID(D).bytes, "policy", "FirewallPolicy",
            json.dumps({"name": "policy", "ruleSets": [{"rules": [B]}]}),
        ))
        accounting = {}
        config = map_deployment(deployment_records(connection, accounting=accounting), "1", "2")
    assert accounting["objects"]["binary_uuid_encoding"] == "network"
    assert config.access_control_policies[0].source_id == D
    assert config.access_control_policies[0].rules[0].source_id == B


def test_intrusion_layer_has_separate_bounded_json_limit():
    import json
    import sqlite3
    from fwmigrate.collection.cisco_ftd.fmc.backup.deployment import (
        _MAX_INTRUSION_LAYER_BYTES, _MAX_JSON_BYTES, _count_rows, deployment_records,
    )

    with sqlite3.connect(":memory:") as connection:
        for table in ("objects", "policies"):
            connection.execute(f"CREATE TABLE {table}(uuid TEXT, name TEXT, type TEXT, data TEXT)")
        for kind, size in (("IntrusionLayer", _MAX_JSON_BYTES + 1),
                           ("IntrusionPDL", _MAX_JSON_BYTES + 1),
                           ("IntrusionLayer", _MAX_INTRUSION_LAYER_BYTES + 1)):
            payload = json.dumps({"name": "fixture", "padding": "x" * size})
            connection.execute("INSERT INTO objects VALUES (?, ?, ?, ?)", (A, "fixture", kind, payload))
        counts = _count_rows(connection, "objects")
        assert counts["valid_json"] == 1 and counts["oversized_json"] == 2
        records = list(deployment_records(connection))
        assert records[0][3]["name"] == "fixture"
        assert records[1][3] is None and records[2][3] is None


def test_accounting_separates_selector_evidence_and_hides_sensitive_labels():
    config = map_deployment([
        ("objects", A, "FirewallRule", {"name": "R", "disabled": False, "services": {"literals": [
            {"protocol": "tcp", "port": "443", "code": "", "name": None}]},
            "sourceNetworks": {"objects": []}, "secretKey": "never-retain", "custom-label": "never-retain"}),
        ("policies", B, "FirewallPolicy", {"name": "P", "ruleSets": [{"type": "category", "rules": [A]}],
         "defaultRule": {"action": "BLOCK", "logging": {"end": "true", "secret": "never-retain"}}})
    ], "1", "2")
    rule = config.access_control_policies[0].rules[0]
    assert rule.destination_ports[0].value == {"protocol": "tcp", "port": "443"}
    assert rule.category == "category" and rule.source_networks is None
    assert config.access_control_default_actions[0].raw_extra == {"logging": {"end": True}}
    status = {row["name"]: row["status"] for row in config.source_metadata["field_accounting"]}
    assert status["FirewallRule.sourcePorts"] == "Unavailable"
    assert status["FirewallRule.sourceNetworks"] == "Not configured"
    assert status["FirewallRule.services"] == "Partial"
    assert status["FirewallRule.disabled"] == "Extracted"
    assert status["FirewallRule.other"] == "Unverified"
    assert "never-retain" not in config.model_dump_json()
    assert "custom-label" not in config.model_dump_json()


def test_diagnostic_record_inventory_masks_dynamic_fields_and_retains_invalid_counts():
    import sqlite3
    import json
    from scripts.diagnostics.inspect_fmc_backup import inspect_records

    db = sqlite3.connect(":memory:")
    try:
        for table in ("objects", "policies"):
            db.execute(f"CREATE TABLE {table} (type TEXT, data TEXT)")
        db.execute("INSERT INTO objects VALUES (?,?)", ("private-label", '{"private-label":"192.0.2.1","password":"secret"}'))
        db.execute("INSERT INTO objects VALUES ('NetworkObject','bad')")
        report = {}
        inspect_records(db, report)
        assert report["records"]["objects.NetworkObject"]["invalid_or_oversize"] == 1
        assert report["fields"]["objects.Other1"]["excluded"] == 1
        assert not any(word in json.dumps(report) for word in ("private-label", "192.0.2.1", "secret"))
    finally:
        db.close()


def test_field_shapes_keep_false_distinct_from_empty_and_missing():
    from fwmigrate.vendors.cisco_ftd.fmc.backup.field_coverage import FieldCoverage

    coverage = FieldCoverage()
    coverage.observe("FirewallRule", {"comments": [], "disabled": False, "timeRange": None}, True)
    assert coverage.shapes["FirewallRule.comments"] == {"empty": 1}
    assert coverage.counts["FirewallRule.comments"] == {"Unavailable": 1}
    assert coverage.shapes["FirewallRule.disabled"] == {"populated": 1}
    assert coverage.shapes["FirewallRule.timeRange"] == {"null": 1}
    assert coverage.shapes["FirewallRule.action"] == {"absent": 1}


def test_archived_family_coverage_requires_separate_evidence():
    from fwmigrate.vendors.cisco_ftd.derived import build_ftd_derived_views

    config = map_deployment([
        ("policies", A, "IdentityPolicy", {"categories": [{"rules": []}]}),
        ("policies", B, "DNSPolicy", {"rules": []}),
    ], "1", "2")
    config.source_metadata["coverage"]["vpn"] = {"status": "PARTIAL"}
    completeness = build_ftd_derived_views(config).source_plane_completeness
    assert completeness["s2s_vpn"] == completeness["ra_vpn"] == "unknown"
    assert completeness["identity"] == completeness["dns"] == "partial"
    assert completeness["intrusion"] == "unknown"


def test_field_outcomes_follow_emitted_values_and_rejections():
    cfg = map_deployment([
        ("objects", A, "RuleClassification", {"class": "test", "ord": 0, "priority": False, "extra": []}),
        ("objects", B, "CloudCategory", {"state": "active", "deleted": 0, "to_be_deleted": 0,
                                        "mnemonic": "test", "index": 9}),
        ("objects", C, "CloudCategory", {"state": "disabled", "mnemonic": "rejected"}),
        ("policies", D, "NGFWPolicy", {"isClustered": False}),
    ], "1", "2")
    outcomes = {(r["name"], r["status"]) for r in cfg.source_metadata["field_accounting"]}
    assert {("RuleClassification.ord", "Extracted"), ("RuleClassification.priority", "Unsupported"),
            ("CloudCategory.state", "Validation only"), ("CloudCategory.index", "Unsupported"),
            ("CloudCategory.mnemonic", "Unsupported"), ("NGFWPolicy.isClustered", "Extracted")} <= outcomes
    assert cfg.source_metadata["field_shapes"]["RuleClassification.other"] == {"empty": 1}


def test_management_field_outcomes_follow_actual_safe_projections():
    cfg = map_deployment([
        ("objects", A, "PKI_ExternalCA", {"valid_start_date": "Jan 2 03:04:05 2024 GMT",
          "valid_end_date": "invalid", "signature_algorithm": "sha256WithRSAEncryption",
          "is_cert_authority": 0, "certificate": "forbidden"}),
        ("objects", B, "IdentityRealm", {"type": "AD", "enabled": 0, "auth_session_timeout": 0,
          "guest_session_timeout": False, "updateInterval": "0", "directory_configurations": [{"user": "forbidden"}]}),
        ("objects", C, "AlertConfig", {"type": "syslog", "enabled": False, "syslog": {"port": 0, "password": "forbidden"}}),
        ("objects", D, "NGFWHA", {"primary_device": A, "original_primary_device": "invalid",
                                  "secondary_devices": [B, "invalid"]}),
        ("objects", "55555555-5555-4555-8555-555555555555", "NetworkDiscovery", {"description": "password forbidden", "hrules": [None],
                                                       "userConfig": {"http": False}}),
    ], "1", "2")
    outcomes = {(row["name"], row["status"]) for row in cfg.source_metadata["field_accounting"]}
    assert {
        ("PKI_ExternalCA.valid_start_date", "Extracted"), ("PKI_ExternalCA.valid_end_date", "Unsupported"),
        ("PKI_ExternalCA.signature_algorithm", "Extracted"), ("PKI_ExternalCA.is_cert_authority", "Extracted"),
        ("IdentityRealm.enabled", "Extracted"), ("IdentityRealm.auth_session_timeout", "Extracted"),
        ("IdentityRealm.guest_session_timeout", "Unsupported"), ("IdentityRealm.updateInterval", "Extracted"),
        ("IdentityRealm.directory_configurations", "Partial"), ("AlertConfig.enabled", "Extracted"),
        ("AlertConfig.syslog", "Partial"), ("NGFWHA.primary_device", "Extracted"),
        ("NGFWHA.original_primary_device", "Unsupported"), ("NGFWHA.secondary_devices", "Unsupported"),
        ("NetworkDiscovery.description", "Unsupported"), ("NetworkDiscovery.hrules", "Unverified"),
        ("NetworkDiscovery.userConfig", "Partial"),
    } <= outcomes
    assert "forbidden" not in cfg.model_dump_json()


def test_masked_populated_rule_and_category_fields_remain_unverified():
    from fwmigrate.vendors.cisco_ftd.fmc.backup.field_coverage import FieldCoverage

    coverage = FieldCoverage()
    coverage.observe("FirewallRule", {"privateField": [1], "otherField": None}, True)
    coverage.observe("CloudCategory", {"privateField": False}, True)
    assert coverage.counts["FirewallRule.other"] == {"Unverified": 1, "Unsupported": 1}
    assert coverage.counts["CloudCategory.other"] == {"Unverified": 1}
    assert "privateField" not in str(coverage.rows())
