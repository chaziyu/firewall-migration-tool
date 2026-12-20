from fwmigrate.vendors.cisco_ftd.fmc.backup.lina import select_network_lines


def test_lina_projection_omits_unmodeled_and_secret_bearing_statements():
    text = (
        "hostname synthetic\n"
        "interface GigabitEthernet0/0\n"
        " nameif outside\n"
        " description not retained\n"
        " ip address 192.0.2.2 255.255.255.0\n"
        " no shutdown\n"
        "tunnel-group synthetic ipsec-attributes\n"
        " ikev1 pre-shared-key synthetic-secret\n"
        "route outside 0.0.0.0 0.0.0.0 192.0.2.1 1\n"
    )
    projected, omitted, offsets = select_network_lines(text)
    assert "synthetic-secret" not in projected
    assert "description" not in projected
    assert " ip address 192.0.2.2 255.255.255.0" in projected
    assert "route outside" in projected
    assert offsets == [2, 3, 5, 6, 9]
    assert omitted == 4


def test_lina_projection_ignores_invalid_route():
    projected, omitted, offsets = select_network_lines("route outside not-an-ip 0.0.0.0 192.0.2.1")
    assert not projected
    assert omitted == 1
    assert offsets == []


def test_archived_tracking_management_and_dhcp(tmp_path):
    from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import map_deployment
    from fwmigrate.vendors.cisco_ftd.fmc.backup.lina import add_selected_lina

    config = map_deployment([], "1", "2")
    member = tmp_path / "cli"
    member.write_text("route inside 192.0.2.0 255.255.255.0 192.0.2.1 10 track 3\n"
                      "icmp deny any echo inside\n"
                      "dhcpd address 192.0.2.5-192.0.2.10 inside\n"
                      "dhcprelay server 192.0.2.12 inside\n"
                      "dhcpd dns 192.0.2.20 interface inside\n"
                      "dhcpd address invalid-secret inside\n")
    add_selected_lina(config, member, "member", byte_limit=4096)
    assert config.static_routes[0].source_attributes["track_id"] == 3
    assert config.static_routes[0].administrative_distance == 10
    assert [item.setting for item in config.management_settings] == [
        "icmp access", "dhcp pool", "dhcp relay server", "dhcp dns"]
    assert "invalid-secret" not in config.model_dump_json()


def test_archived_acl_preserves_expansion_without_copying_operands_or_remarks():
    from fwmigrate.vendors.cisco_ftd.derived.reconciliation import reconcile_acl_evidence
    from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import map_deployment

    uid = "12345678-1234-4123-8123-123456789abc"
    config = map_deployment([
        ("objects", uid, "FirewallRule", {"id": 9}),
        ("policies", None, "FirewallPolicy", {"name": "sample", "defaultRule": {"id": 10},
                                             "ruleSets": [{"rules": [uid]}]}),
        ("policies", None, "PrefilterPolicy", {"name": "filter", "defaultRule": {"id": 10}}),
    ], "1", "2")
    assert reconcile_acl_evidence(config)[9]["status"] == "CLI_UNAVAILABLE"
    lines = [
        "access-list sample remark rule-id 9: private-note",
        "access-list sample advanced permit ip object sensitive-operand any rule-id 9",
        "access-list sample advanced deny ip any any rule-id 9",
        "access-list sample advanced trust ip any any rule-id 10",
        "access-list sample remark rule-id 11: unrelated",
        "access-list sample remark text rule-id 9",
        "access-list sample extended permit ip any any",
        "access-list sample remark rule-id 9: password marker",
        "access-list sample remark " + "x" * 8200,
    ]
    counts = {"candidates": 0, "unsupported": 0, "excluded": 0, "truncated": 0, "rows": []}
    select_network_lines("\n".join(lines), acl=counts)
    assert counts.pop("unidentified") == [{"line": 7, "kind": "extended", "action": "permit", "acl_ordinal": 1}]
    config.source_metadata["lina_acl_rows"] = counts.pop("rows")
    config.source_metadata["lina_acl_counts"] = counts
    assert counts == {"candidates": 9, "unsupported": 1, "without_rule_id": 1, "excluded": 1, "truncated": 1}
    result = reconcile_acl_evidence(config)
    assert result[9]["lines"] == [1, 2, 3] and result[9]["status"] == "MIXED_ACTIONS"
    assert result[9]["truncated"] and result[10]["status"] == "AMBIGUOUS"
    assert result[11]["status"] == "CLI_ONLY"
    assert all(value not in str(config.source_metadata) for value in ("sensitive-operand", "private-note", "marker"))


def test_unknown_inspection_protocols_are_unverified():
    from fwmigrate.vendors.cisco_ftd.fmc.backup.lina_system import _PolicyStatements

    policy = _PolicyStatements({})
    assert policy.observe("policy-map type inspect unknown MAP", 1) is None
    assert policy.observe("class-map type inspect unknown CLASS", 2) is None
    assert policy.observe("policy-map type inspect dns MAP", 3)["protocol"] == "dns"
    assert policy.counts == {"unsupported": 2, "recognized": 1}
    assert policy.observe("policy-map MAP", 4)["kind"] == "policy-map"
    assert policy.observe(" class CLASS", 5)["kind"] == "policy-class"
    assert policy.observe("  inspect rsh", 6)["protocol"] == "rsh"
    assert policy.observe("  inspect xdmcp", 7)["protocol"] == "xdmcp"


def test_scoped_acl_and_inspection_maps_keep_ownership_without_acl_names(tmp_path):
    from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import map_deployment
    from fwmigrate.vendors.cisco_ftd.fmc.backup.lina import add_selected_lina
    from fwmigrate.vendors.cisco_ftd.derived import build_ftd_derived_views

    cli = tmp_path / "member"
    cli.write_text("""access-list PRIVATE_ACL advanced permit ip any any rule-id 7
access-list PRIVATE_ACL extended permit ip any any
access-group PRIVATE_ACL global
access-group MISSING_ACL in interface inside
access-group PRIVATE_ACL global
policy-map GLOBAL
 class DEFAULT
  inspect dns DNSMAP
  inspect h323 h225
 class OTHER
  inspect sip
policy-map type inspect dns DNSMAP
 parameters
  unknown private-value
class-map DEFAULT
 match access-list PRIVATE_ACL
class-map OTHER
 match default-inspection-traffic
service-policy GLOBAL global
policy-map GLOBAL
 class DEFAULT
  inspect ftp
!
  inspect http
webvpn
 enable outside
""", encoding="utf8")
    rule_id = "11111111-1111-4111-8111-111111111111"
    config = map_deployment([
        ("objects", rule_id, "FirewallRule", {"id": 7}),
        ("policies", "22222222-2222-4222-8222-222222222222", "FirewallPolicy",
         {"ruleSets": [{"rules": [rule_id]}]}),
    ], "1", "2")
    add_selected_lina(config, cli, "member", byte_limit=8192)
    derived = build_ftd_derived_views(config)
    assert [b["status"] for b in derived.acl_bindings] == ["ACL_OBSERVED", "ACL_NOT_OBSERVED", "ACL_OBSERVED"]
    assert len(derived.acl_evidence[7]["acl_bindings"]) == 2
    records = derived.policy_map_evidence
    assert records[8]["policy_line"] == 6 and records[8]["class_line"] == 7
    assert records[8]["target_line"] == 12
    assert records[16]["target_status"] == "OBSERVED"
    assert records[19]["target_status"] == "AMBIGUOUS"
    assert 24 not in records
    assert config.source_metadata["lina_acl_unidentified"][0]["line"] == 2
    dumped = config.model_dump_json()
    assert all(value not in dumped for value in ("PRIVATE_ACL", "MISSING_ACL", "private-value"))
