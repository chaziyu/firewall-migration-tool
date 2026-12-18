from fwmigrate.vendors.cisco_ftd.derived import build_ftd_derived_views
from fwmigrate.vendors.cisco_ftd.fmc.backup.lina_objects import add_lina_objects
from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import map_deployment


def test_lina_forward_references_do_not_use_native_same_name():
    uid = "12345678-1234-4123-8123-123456789abc"
    config = map_deployment([("objects", uid, "NetworkObject", {
        "uuid": uid, "name": "HOST", "isGroup": False, "ip": ["192.0.2.1"]})], "1", "2")
    add_lina_objects(config, """object-group network OUTER
 group-object INNER
 network-object object HOST
 network-object 198.51.100.0 255.255.255.0
object-group network INNER
 network-object host 192.0.2.2
object network HOST
 host 192.0.2.3
""", "synthetic")
    derived = build_ftd_derived_views(config)
    assert not derived.unresolved_references
    assert len(config.network_addresses) == 2
    outer = config.network_groups[0]
    assert outer.literal_members[0].value == "198.51.100.0/24"
    assert outer.members[0].source_attributes["source_line_number"] == 2
    assert {r["target_id"] for r in derived.resolved_references} == {
        "lina:network:INNER", "lina:network:HOST"}


def test_duplicate_and_unsupported_lina_definitions_remain_visible():
    config = map_deployment([], "1", "2")
    add_lina_objects(config, """object-group network G
 network-object object DUP
 network-object object BAD
object network DUP
 host 192.0.2.1
object network DUP
 host 192.0.2.2
object network BAD
 fqdn example.test unsupported 10
""", "synthetic")
    derived = build_ftd_derived_views(config)
    assert len(config.network_addresses) == 2
    assert len({item.source_id for item in config.network_addresses}) == 2
    assert [(item.status, item.reference) for item in derived.unresolved_references] == [
        ("AMBIGUOUS", "lina:network:DUP"), ("UNSUPPORTED_FORMAT", "lina:network:BAD")]
    assert derived.unresolved_references[1].source_evidence["reference_line"] == 3
    assert derived.unresolved_references[1].source_evidence["unavailable_definitions"] == [
        {"line": 8, "reason": "unsupported_fqdn_grammar"}]


def test_fqdn_and_nested_cycle_are_separate_from_unverified_syntax():
    config = map_deployment([], "1", "2")
    add_lina_objects(config, """object network DNS
 fqdn v4 example.test
object-group network A
 group-object B
 network-object object DNS
object-group network B
 group-object A
""", "synthetic")
    derived = build_ftd_derived_views(config)
    assert config.network_addresses[0].address_type == "FQDN"
    assert [issue.reason for issue in derived.unresolved_references] == ["group-cycle"]


def test_partial_group_keeps_valid_members_and_unparsed_line_evidence():
    config = map_deployment([], "1", "2")
    add_lina_objects(config, """object-group network GROUP
 network-object host 192.0.2.1
 network-object host invalid
""", "synthetic")
    group = config.network_groups[0]
    assert len(group.literal_members) == 1
    assert group.source_attributes["definition_complete"] is False
    assert group.source_attributes["unparsed_member_lines"] == [3]


def test_ftd_fqdn_ids_preserve_source_and_do_not_change_asa():
    from fwmigrate.vendors.cisco_asa.parser import CiscoASAParser

    config = map_deployment([], "1", "2")
    text = """object network unrelated
 fqdn example.test id 1001
object network second
 fqdn v4 internal id 1002
object network third
 fqdn v6 ipv6.example.test id 1003
object network numeric
 fqdn 192.0.2.1 id 1004
object network bad
 fqdn bad.test id nope
object-group network group
 network-object object unrelated
 network-object object second
 network-object object third
 network-object object numeric
 network-object object bad
"""
    add_lina_objects(config, text, "synthetic")
    assert CiscoASAParser(text).parse_raw().network_objects[0].requires_manual_review
    assert [(x.value, x.address_family, x.source_attributes["fqdn_id"],
             x.source_attributes["fqdn_line_number"]) for x in config.network_addresses] == [
        ("example.test", None, "1001", 2), ("internal", "ipv4", "1002", 4),
        ("ipv6.example.test", "ipv6", "1003", 6), ("192.0.2.1", None, "1004", 8)]
    assert config.network_addresses[-1].source_attributes["fqdn_reference_unverified"]
    derived = build_ftd_derived_views(config)
    assert len(derived.resolved_references) == 4
    assert [issue.status for issue in derived.unresolved_references] == ["UNSUPPORTED_FORMAT"]


def test_identical_network_definitions_and_nat_reopening_keep_provenance():
    config = map_deployment([], "1", "2")
    add_lina_objects(config, """object network A
 subnet 192.0.2.0 255.255.255.0
object network A
 nat (inside,outside) dynamic interface
object network A
 subnet 192.0.2.0 255.255.255.0
object-group network G
 network-object object A
""", "synthetic")
    assert len(config.network_addresses) == 1
    attrs = config.network_addresses[0].source_attributes
    assert attrs["nat_reopening_lines"] == [3]
    assert attrs["duplicate_source_lines"] == [5]
    assert not build_ftd_derived_views(config).unresolved_references
