from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import map_deployment


def test_reviewed_fields_preserve_evidence_without_claiming_compound_support():
    uid = "00000000-0000-0000-0000-000000000001"
    tag = "00000000-0000-0000-0000-000000000002"
    config = map_deployment([
        ("objects", uid, "PrefilterRule", {"uuid": uid, "name": "rule", "comments": "Review", "tunnelTag": tag}),
        ("policies", tag, "NetworkDiscovery", {"uuid": tag, "name": "discovery", "netflow": {"enabled": True}}),
    ], "1", "2")
    outcomes = {row["name"]: row["status"] for row in config.source_metadata["field_accounting"]}
    assert outcomes["PrefilterRule.comments"] == "Extracted"
    assert outcomes["PrefilterRule.tunnelTag"] == "Partial"
    assert outcomes["NetworkDiscovery.netflow"] == "Unverified"
    assert config.prefilter_rules[0].raw_extra["native_rule_settings"]["tunnelTag"] == tag


def test_reviewed_empty_and_null_fields_are_not_extracted():
    uid = "00000000-0000-0000-0000-000000000001"
    config = map_deployment([
        ("objects", uid, "IdentityRealm", {"uuid": uid, "name": "realm", "description": None, "proxy": ""}),
    ], "1", "2")
    outcomes = {row["name"]: row["status"] for row in config.source_metadata["field_accounting"]}
    assert outcomes["IdentityRealm.description"] == "Unavailable"
    assert outcomes["IdentityRealm.proxy"] == "Not configured"
    assert "IdentityRealm.other" not in outcomes
