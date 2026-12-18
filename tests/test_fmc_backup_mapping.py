from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import map_deployment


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
