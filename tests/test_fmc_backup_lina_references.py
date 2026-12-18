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
