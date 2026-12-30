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


def test_fqdn_id_needs_unique_scoped_compatible_literal():
    from fwmigrate.vendors.cisco_ftd.derived.reconciliation import reconcile_fqdn_evidence

    def result(value, cli, selection="HEURISTIC_FULL_CANDIDATE"):
        config = map_deployment([("objects", None, "NetworkObject", {
            "name": "a", "isGroup": False, "fqdnId": 17, "ip": [value]})], "1", "2")
        add_lina_objects(config, cli, "member")
        config.source_metadata["lina_evidence"] = {"selection": selection}
        return reconcile_fqdn_evidence(config)[("archive:1/revision:2", "17")]

    cli = "object network a\n fqdn v4 example.org id 17\n"
    assert result("EXAMPLE.org", cli) == "ID_LITERAL_MATCH"
    assert result("example.org", cli, "MANUAL_UNVERIFIED") == "MANUAL_CANDIDATE"
    assert result("example.org", "") == "NATIVE_ONLY"
    assert result("different.org", cli) == "CONFLICT"
    assert result("192.0.2.1", cli) == "UNVERIFIED_OPERAND"
    assert result("192.0.2.1", cli.replace("example.org", "192.0.2.1")) == "ID_NUMERIC_LITERAL_MATCH"
    assert result("example.org", cli.replace("network a", "network b")) == "NAME_OR_SCOPE_CONFLICT"
    assert result("example.org", cli + cli.replace("network a", "network b")) == "AMBIGUOUS"


def test_fqdn_cross_revision_and_family_conflicts_do_not_match():
    from fwmigrate.vendors.cisco_ftd.derived.reconciliation import reconcile_fqdn_evidence

    config = map_deployment([("objects", None, "NetworkObject", {
        "name": "a", "isGroup": False, "fqdnId": 7, "ip": ["example.org"]})], "1", "2")
    add_lina_objects(config, "object network a\n fqdn v4 example.org id 7\n", "member")
    left, right = config.network_addresses
    left.address_family, right.address_family = "v6", "v4"
    assert list(reconcile_fqdn_evidence(config).values()) == ["CONFLICT"]
    right.source_context = "archive:1/revision:3"
    assert list(reconcile_fqdn_evidence(config).values()) == ["NATIVE_ONLY"]


def test_fqdn_cli_candidate_is_visible_without_mutating_native_source():
    from io import BytesIO
    from types import SimpleNamespace
    from openpyxl import load_workbook
    from fwmigrate.vendors.cisco_ftd.export.excel import export_ftd_excel
    from fwmigrate.vendors.cisco_ftd.web_report.builder import build_ftd_preview

    config = map_deployment([("objects", None, "NetworkObject", {
        "name": "a", "isGroup": False, "fqdnId": 7, "ip": ["example.org"]})], "1", "2")
    add_lina_objects(config, "object network a\n fqdn v4 example.org id 7\n", "member")
    assert config.network_addresses[0].address_family is None
    result = SimpleNamespace(config=config, derived=build_ftd_derived_views(config), validation=SimpleNamespace(issues=[]))
    row = build_ftd_preview(result, detail_section="addresses")["rows"][0]
    assert row["fqdn_evidence"] == "ID_LITERAL_MATCH"
    assert row["fqdn_cli_candidate"] == "ipv4 · line 2 · member"
    output = BytesIO()
    export_ftd_excel(result, output)
    output.seek(0)
    book = load_workbook(output, read_only=True, data_only=True)
    try:
        header, first = book["Addresses"].iter_rows(min_row=3, max_row=4, values_only=True)
        assert dict(zip(header, first))["FQDN CLI Candidate"] == "ipv4 · line 2 · member"
    finally:
        book.close()


def test_fqdn_marker_preserves_ip_network_and_range_precedence():
    from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import _literal
    from fwmigrate.vendors.cisco_ftd.derived.reconciliation import address_reconcile_key

    for literal, kind in (("192.0.2.1", "Host"), ("192.0.2.1-192.0.2.2", "Range"),
                          ("2001:db8::1", "Host"), ("2001:db8::/64", "Network"), ("a-b.test", "FQDN")):
        assert _literal(literal, fqdn=True)[1] == kind
    assert address_reconcile_key({"name": "Host", "value": "192.0.2.1/32"}) == ("host", "192.0.2.1")
    assert address_reconcile_key({"name": "Host", "value": "192.0.2.1"}) == ("host", "192.0.2.1")


def test_semantic_reconciliation_stays_within_archive_domain_scope():
    from fwmigrate.vendors.cisco_ftd.derived.reconciliation import (
        address_reconcile_key,
        reconcile_named_records,
    )

    native = {
        "name": "Shared Net",
        "value": "192.0.2.1",
        "source_plane": "fmc-backup",
        "_reconcile_scope": ("archive:1/revision:2", "domain-a", None, "domain"),
    }
    other_domain_cli = {
        "name": "Shared Net",
        "value": "192.0.2.1",
        "source_plane": "fmc-backup-lina",
        "_reconcile_scope": ("archive:1/revision:2", "domain-b", "device-b", "device"),
    }
    rows = reconcile_named_records(
        [native, other_domain_cli], is_fmc_backup=True, key_fn=address_reconcile_key
    )
    assert len(rows) == 2
    assert all(not row.get("reconciled") for row in rows)
    assert all("_reconcile_scope" not in row for row in rows)

    selected_domain_cli = {
        **other_domain_cli,
        "_reconcile_scope": ("archive:1/revision:2", "domain-a", "device-a", "device"),
    }
    selected_domain_native = {
        **native,
        "_reconcile_scope": ("archive:1/revision:2", "domain-a", None, "domain"),
    }
    rows = reconcile_named_records(
        [selected_domain_native, selected_domain_cli], is_fmc_backup=True, key_fn=address_reconcile_key
    )
    assert len(rows) == 1
    assert rows[0]["reconciled"] is True


def test_lina_descriptions_are_bounded_separate_and_reconciled():
    from io import BytesIO
    from types import SimpleNamespace
    from openpyxl import load_workbook
    from fwmigrate.vendors.cisco_ftd.export.excel import export_ftd_excel
    from fwmigrate.vendors.cisco_ftd.web_report import build_ftd_preview

    config = map_deployment([("objects", None, "NetworkObject", {
        "name": "A", "isGroup": False, "ip": ["192.0.2.1"]})], "1", "2")
    add_lina_objects(config, """object network A
 description Office network
 host 192.0.2.1
object network A
 description Office network
 host 192.0.2.1
object network A
 nat (inside,outside) dynamic interface
object network B
 description password synthetic-secret
 host 192.0.2.2
object network C
 description =formula
 fqdn example.test id 10
object-group network G
 description first
 description second
 network-object object A
object service S
 description unbound
 service tcp destination eq 80
""", "synthetic")
    a, b, c = config.network_addresses[1:]
    assert a.description == "Office network"
    assert a.source_attributes["lina_description_evidence"]["lines"] == [2, 5]
    assert a.source_attributes["nat_reopening_lines"] == [7]
    assert b.description is None and c.description is None
    assert c.source_attributes["fqdn_line_number"] == 14
    group = config.network_groups[0]
    assert group.description is None
    assert group.source_attributes["lina_description_evidence"]["status"] == "CONFLICT"
    counts = config.source_metadata["lina_object_evidence"]
    assert counts["description_occurrences"] == 7
    assert sum(counts.get("description_" + k, 0) for k in (
        "retained", "duplicate", "conflicting", "suppressed", "truncated", "unbound")) == 7
    derived = build_ftd_derived_views(config)
    result = SimpleNamespace(config=config, derived=derived, validation=SimpleNamespace(issues=[]))
    row = build_ftd_preview(result, detail_section="addresses")["rows"][0]
    assert row["description"] is None
    assert row["lina_description_evidence"][0]["description"] == "Office network"
    output = BytesIO()
    export_ftd_excel(result, output)
    output.seek(0)
    book = load_workbook(output, read_only=True, data_only=True)
    try:
        header, first = book["Addresses"].iter_rows(min_row=3, max_row=4, values_only=True)
        record = dict(zip(header, first))
        assert record.get("Description") is None and "Office network" in record["LINA Description Evidence"]
    finally:
        book.close()
    assert "synthetic-secret" not in config.model_dump_json()
    assert "=formula" not in config.model_dump_json()
