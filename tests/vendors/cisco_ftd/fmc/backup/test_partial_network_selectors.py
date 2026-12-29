from uuid import UUID

from fwmigrate.vendors.cisco_ftd.derived import build_ftd_derived_views
from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import map_deployment


def test_mixed_selector_keeps_evidence_without_broadening_rule():
    uid = lambda n: str(UUID(int=n))
    config = map_deployment([
        ("objects", uid(2), "NetworkObject", {"name": "Host", "isGroup": False, "ip": ["192.0.2.1"]}),
        ("objects", uid(1), "FirewallRule", {"name": "Rule", "sourceNetworks": {
            "objects": [uid(2), "invalid"], "literals": ["192.0.2.2"],
            "geo_objects": [uid(3)], "geo_literals": ["unknown"]}}),
        ("policies", uid(4), "FirewallPolicy", {"name": "Policy", "ruleSets": [{"rules": [uid(1)]}]}),
    ], "1", "2")
    rule = config.access_control_policies[0].rules[0]
    assert rule.source_networks is None
    evidence = rule.raw_extra["native_rule_settings"]["partial_network_selectors"]["sourceNetworks"]
    assert evidence["object_ids"] == [uid(2)]
    assert evidence["ip_literals"] == ["192.0.2.2"]
    assert evidence["geo_object_ids"] == [uid(3)]
    assert evidence["unverified_entries"] == 2
    coverage = {row["name"]: row["status"] for row in config.source_metadata["field_accounting"]}
    assert coverage["FirewallRule.sourceNetworks"] == "Partial"
    refs = build_ftd_derived_views(config).resolved_references
    assert any(row["field"] == "sourceNetworks.partial" and row["target_id"] == uid(2) for row in refs)
