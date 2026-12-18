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
