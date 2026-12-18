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
    from fwmigrate.collection.cisco_ftd.fmc.backup_deployment import infer_uuid_encoding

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
    from fwmigrate.collection.cisco_ftd.fmc.backup_deployment import deployment_records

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
