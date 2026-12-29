from types import SimpleNamespace

from fwmigrate.vendors.cisco_asa.derived import build_asa_derived_views
from fwmigrate.vendors.cisco_asa.export.excel import _configuration_rows
from fwmigrate.vendors.cisco_asa.parser import CiscoASAParser
from fwmigrate.vendors.cisco_asa.presentation_schema import SHEET_HEADERS
from fwmigrate.vendors.cisco_asa.web_report.policies import build_nat_rows


def _derive(source):
    return build_asa_derived_views(CiscoASAParser(source).parse_raw())


def test_modern_nat_uses_network_namespace_without_merging_alias_values():
    derived = _derive("""ASA Version 9.12(3)
names
name 198.51.100.9 SHARED
object network SHARED
 subnet 192.0.2.0 255.255.255.0
object network MAPPED
 host 203.0.113.10
nat (any,any) source static SHARED MAPPED
""")
    row = derived.nat_relationships.rules[0]
    assert not row.issues
    assert row.real_source.type == "subnet"
    assert row.real_source.value != "198.51.100.9"


def test_legacy_or_unknown_version_keeps_alias_collision_ambiguous():
    for version in ("", "ASA Version 8.2(5)\n"):
        derived = _derive(version + """names
name 198.51.100.9 SHARED
object network SHARED
 host 192.0.2.1
nat (any,any) source static SHARED SHARED
""")
        assert all(issue.status.value == "AMBIGUOUS" for issue in derived.nat_relationships.rules[0].issues)
        assert derived.nat_relationships.rules[0].issues


def test_modern_nat_does_not_resolve_alias_only_or_duplicate_objects():
    derived = _derive("""ASA Version 9.12(3)
names
name 198.51.100.9 ALIAS
object network DUP
 host 192.0.2.1
object network DUP
 host 192.0.2.2
nat (any,any) source static DUP ALIAS
""")
    issues = {issue.reference_context: issue.status.value for issue in derived.nat_relationships.rules[0].issues}
    assert issues == {"real-source": "AMBIGUOUS", "mapped-source": "UNRESOLVED"}


def test_service_directions_and_incoming_destination_are_reported():
    derived = _derive("""ASA Version 9.12(3)
object network CLIENT
 host 192.0.2.1
object network PUBLIC
 host 198.51.100.1
object network SERVER
 host 192.0.2.2
object service S1
 service tcp source eq 1000
object service S2
 service tcp source eq 2000
object service D1
 service tcp destination eq 8443
object service D2
 service tcp destination eq 443
object service M1
 service tcp source eq 1000 destination eq 8443
object service M2
 service tcp source eq 2000 destination eq 443
nat (any,any) source static CLIENT interface service S1 S2
nat (any,any) source static CLIENT CLIENT destination static PUBLIC SERVER service D1 D2
nat (any,any) source static CLIENT SERVER destination static PUBLIC SERVER service M1 M2
""")
    source, destination, mixed = derived.nat.rules
    assert (source.service_mapping.direction, source.service_mapping.original_source,
            source.service_mapping.translated_source) == ("source", "S1", "S2")
    assert (destination.service_mapping.direction, destination.service_mapping.original_destination,
            destination.service_mapping.translated_destination) == ("destination", "D1", "D2")
    assert mixed.service_mapping.direction == "mixed"
    assert (mixed.service_mapping.original_source, mixed.service_mapping.original_destination) == ("M1", "M1")
    rows = build_nat_rows(derived)
    assert (rows[1]["incoming_original_destination"], rows[1]["incoming_translated_destination"]) == ("PUBLIC", "SERVER")
    assert rows[0]["service_mapping"]["direction"] == "source"
    assert derived.nat.vips[1].mapped_service is None


def test_unmatched_service_protocol_remains_unknown():
    derived = _derive("""object service A
 service tcp source eq 1000
object service B
 service udp source eq 2000
nat (any,any) source static CLIENT interface service A B
""")
    mapping = derived.nat.rules[0].service_mapping
    assert mapping.direction == "unknown" and mapping.issue
    assert mapping.issue in derived.nat.rules[0].issues


def test_object_service_identical_tokens_are_a_constraint():
    derived = _derive("""object network SERVER
 host 192.0.2.2
 nat (inside,outside) static 198.51.100.2 service tcp 443 443
""")
    assert derived.nat.rules[0].object_service_port_action == "unchanged_token"


def test_object_nat_port_tokens_do_not_bind_to_service_objects():
    derived = _derive("""object service www
 service udp destination eq 123
object network SERVER
 host 192.0.2.2
 nat (inside,outside) static 198.51.100.2 service tcp www www
""")
    relationship = derived.nat_relationships.rules[0]
    assert relationship.original_service is None
    assert relationship.translated_service is None
    assert derived.nat.rules[0].object_service_port_action == "unchanged_token"


def test_nat_excel_projection_includes_directional_service_columns():
    config = CiscoASAParser("""object service A
 service tcp source eq 1000
object service B
 service tcp source eq 2000
nat (any,any) source static CLIENT interface service A B
""").parse_raw()
    result = SimpleNamespace(config=config, derived=build_asa_derived_views(config))
    values = next(_configuration_rows(result, "NAT Rules"))
    headers = SHEET_HEADERS["NAT Rules"]
    assert len(values) == len(headers)
    row = dict(zip(headers, values))
    assert (row["Service Direction"], row["Original Source Service"],
            row["Translated Source Service"]) == ("source", "A", "B")
