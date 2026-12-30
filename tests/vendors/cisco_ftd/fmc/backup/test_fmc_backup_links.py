import sqlite3
from uuid import UUID

from fwmigrate.collection.cisco_ftd.fmc.backup.links import _decode, read_revision_links
from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import map_deployment
from fwmigrate.vendors.cisco_ftd.fmc.backup.reference_evidence import account_revision_links
from fwmigrate.vendors.cisco_ftd.derived import build_ftd_derived_views


def test_revision_maps_require_matching_edges_and_unique_encoding(tmp_path):
    ids = [UUID(f"12345678-1234-4123-8123-{i:012d}") for i in range(1, 6)]
    path = tmp_path / "policy.db"
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE DEVICE_POLICY_MAP (DEVICE_UUID BLOB, POLICY_UUID BLOB)")
        db.execute("CREATE TABLE OBJECT_OBJECT_MAP (CONTAINER_UUID BLOB, CONTAINED_UUID BLOB)")
        db.executemany("INSERT INTO OBJECT_OBJECT_MAP VALUES (?,?)", [
            (ids[0].bytes_le, ids[1].bytes_le), (ids[0].bytes_le, ids[2].bytes_le),
            (ids[0].bytes_le, ids[4].bytes_le)])
        db.execute("CREATE VIEW POLICY_OBJECT_MAP AS SELECT * FROM OBJECT_OBJECT_MAP")
    pairs = {(str(ids[0]), str(ids[1])), (str(ids[0]), str(ids[2]))}
    result = read_revision_links(path, set(), reference_pairs=pairs)["maps"]
    assert result["OBJECT_OBJECT_MAP"]["encoding"] == "little"
    assert len(result["OBJECT_OBJECT_MAP"]["matched_edges"]) == 2
    assert result["POLICY_OBJECT_MAP"]["status"] == "UNAVAILABLE"
    assert read_revision_links(path, set(), reference_pairs=set())["maps"]["OBJECT_OBJECT_MAP"]["encoding"] is None
    assert _decode(ids[0].bytes, "unknown") is None


def test_corroborated_edge_is_evidence_not_a_definition():
    owner = "12345678-1234-4123-8123-123456789abc"
    target = "87654321-4321-4432-8432-abcdef123456"
    config = map_deployment([("objects", owner, "NetworkObject", {
        "name": "group", "isGroup": True, "refUuids": [target]})], "1", "2")
    evidence = account_revision_links(config, {"maps": {"OBJECT_OBJECT_MAP": {
        "status": "CORROBORATED_EDGE_ENCODING", "matched_edges": [[owner, target]]}}})
    assert evidence["maps"]["OBJECT_OBJECT_MAP"]["matched_edge_count"] == 1
    assert "matched_edges" not in evidence["maps"]["OBJECT_OBJECT_MAP"]
    issue = build_ftd_derived_views(config).unresolved_references[0]
    assert issue.status == "UNRESOLVED"
    assert issue.source_evidence["backup_link_tables"] == ["OBJECT_OBJECT_MAP"]


def test_device_candidate_counts_preserve_duplicates_and_reject_ambiguous_encoding():
    from fwmigrate.collection.cisco_ftd.fmc.backup.links import _device_policy_evidence

    device, a, b = [UUID(f"12345678-1234-4123-8123-{i:012d}") for i in range(3)]
    rows = [(device.bytes, x.bytes) for x in (a, b, a)] + [(None, b.bytes), (b.bytes, a.bytes)]
    pairs = {(str(device), str(x)) for x in (a, b)}
    info, links = _device_policy_evidence(rows, {str(device)}, {str(a), str(b)}, pairs)
    assert len(links) == 3 and info["duplicate_rows"] == info["unsupported_rows"] == 1
    assert len(info["matched_edges"]) == 2
    info, links = _device_policy_evidence(rows, {str(device), str(UUID(bytes_le=device.bytes))}, set(), pairs)
    assert info["status"] == "AMBIGUOUS" and not links and not info["matched_edges"]


def test_device_link_does_not_corroborate_a_group_member():
    owner, target = "12345678-1234-4123-8123-123456789abc", "87654321-4321-4432-8432-abcdef123456"
    config = map_deployment([("objects", owner, "NetworkObject", {
        "name": "group", "isGroup": True, "refUuids": [target]})], "1", "2")
    account_revision_links(config, {"maps": {"DEVICE_POLICY_MAP": {"matched_edges": [[owner, target]]}}})
    assert "backup_link_tables" not in config.network_groups[0].members[0].source_attributes


def test_domain_hierarchy_keeps_null_and_ambiguous_identifiers_separate(tmp_path):
    domain, other = [UUID(f"12345678-1234-4123-8123-{i:012d}") for i in range(2)]
    path = tmp_path / "policy.db"
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE DOMAIN_HIERARCHY (DOMAIN_ID INTEGER, DOMAIN_UUID, PARENTS_ID)")
        db.executemany("INSERT INTO DOMAIN_HIERARCHY VALUES (?,?,?)", [
            (1, str(domain), None), (2, str(other), "1"), (3, str(domain), "invalid")])
    result = read_revision_links(path, set(), domain_counts={str(domain): 1, str(other): 2})
    hierarchy = result["maps"]["DOMAIN_HIERARCHY"]
    assert hierarchy["uuid_candidate_count"] == 2
    assert [r["status"] for r in hierarchy["records"]] == ["UUID_ID_CANDIDATE", "AMBIGUOUS", "UUID_ID_CANDIDATE"]
    assert hierarchy["records"][0]["parent_value_status"] == "NULL"
    assert hierarchy["records"][1]["parent_id"] == 1
    assert hierarchy["records"][2]["parent_value_status"] == "UNVERIFIED"

    config = map_deployment([("objects", str(domain), "Domain", {"name": "example"})], "1", "2")
    account_revision_links(config, result)
    assert len(config.source_metadata["archived_device_evidence"]["domain_records"][0]["hierarchy_id_candidates"]) == 2


def test_domain_hierarchy_binary_uuid_requires_unambiguous_source_anchor():
    from fwmigrate.collection.cisco_ftd.fmc.backup.links import _domain_hierarchy_evidence

    domain = UUID("12345678-1234-4123-8123-123456789abc")
    other_order = UUID(bytes_le=domain.bytes)
    rows = [(1, domain.bytes, None)]
    assert _domain_hierarchy_evidence(rows, {str(domain): 1})["uuid_candidate_count"] == 1
    ambiguous = _domain_hierarchy_evidence(rows, {str(domain): 1, str(other_order): 1})
    assert ambiguous["records"][0]["status"] == "AMBIGUOUS"
    assert ambiguous["records"][0]["domain_uuid"] is None
    assert _domain_hierarchy_evidence(rows, {})["records"][0]["status"] == "UNVERIFIED"


def test_native_policy_fields_and_rule_paths_corroborate_only_matching_maps(tmp_path):
    from fwmigrate.vendors.cisco_ftd.fmc.backup.native_links import NativeLinkCandidates

    policy, rule, target, varset, missing = [str(UUID(f"12345678-1234-4123-8123-{i:012d}")) for i in range(5)]
    candidates = NativeLinkCandidates()
    config = map_deployment([
        ("objects", policy, "FirewallPolicy", {"name": "policy", "ruleSets": [{"rules": [rule]}],
                                               "advanced": {"intrusionDefaults": {"varset": varset}}}),
        ("objects", rule, "FirewallRule", {"sourceNetworks": {"objects": [target]}, "varset": missing}),
    ], "1", "2", link_candidates=candidates)
    paths = candidates.paths()
    assert paths[policy, varset] == {"advanced.intrusionDefaults.varset"}
    assert paths[policy, target] == {"ruleSets[].rules[] -> FirewallRule.sourceNetworks.objects[]"}
    path = tmp_path / "policy.db"
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE POLICY_OBJECT_MAP (POLICY_UUID BLOB, OBJECT_UUID BLOB)")
        db.executemany("INSERT INTO POLICY_OBJECT_MAP VALUES (?,?)", [
            (UUID(policy).bytes, UUID(target).bytes), (UUID(policy).bytes, UUID(varset).bytes)])
    links = read_revision_links(path, set(), reference_pairs=set(paths))
    evidence = account_revision_links(config, links, paths)
    assert evidence["maps"]["POLICY_OBJECT_MAP"]["source_field_match_counts"] == {
        "advanced.intrusionDefaults.varset": 1, "ruleSets[].rules[] -> FirewallRule.sourceNetworks.objects[]": 1}
    assert {r["target_uuid"] for r in config.source_metadata["policy_map_reference_candidates"]} == {target, varset}
    assert config.access_control_policies[0].raw_extra["backup_map_reference_count"] == 2

    candidates.observe("FirewallRule", {}, rule)
    assert (policy, target) not in candidates.paths()
    candidates.observe("FirewallPolicy", {}, policy)
    assert not any(owner == policy for owner, _ in candidates.paths())


def test_manager_domain_links_are_scoped_and_reject_ambiguous_byte_order():
    from fwmigrate.collection.cisco_ftd.fmc.backup.links import match_manager_links
    from fwmigrate.vendors.cisco_ftd.fmc.backup.reference_evidence import account_manager_domain_links

    domain = UUID("12345678-1234-4123-8123-123456789abc")
    other = UUID(bytes_le=domain.bytes)
    rows = {"domain_control_info": [{"domain_uuid": domain.bytes, "parent_uuid": None}]}
    references = match_manager_links(rows, set(), domain_ids={str(domain)})
    assert references[0]["matched_domain_fields"] == ["domain_uuid"]
    assert not match_manager_links(rows, set(), domain_ids={str(domain), str(other)})
    assert not match_manager_links(rows, {str(domain)})
    config = map_deployment([("objects", str(domain), "Domain", {"name": "example"})], "1", "2")
    account_manager_domain_links(config, references)
    candidate = config.source_metadata["archived_device_evidence"]["domain_records"][0]["manager_domain_candidates"][0]
    assert candidate["scope"] == "MANAGER_BACKUP_UNVERIFIED_FOR_REVISION"
    assert candidate["status"] == "UUID_ID_CANDIDATE"


def test_manager_policy_pairs_do_not_imply_revision_device_ownership():
    from fwmigrate.collection.cisco_ftd.fmc.backup.links import _manager_policy_crosswalk
    from fwmigrate.vendors.cisco_ftd.fmc.backup.device_crosswalk import (
        device_ownership_crosswalk, revision_policy_candidates,
    )

    d1, d2, p1, p2 = [UUID(f"12345678-1234-4123-8123-{i:012d}") for i in range(4)]
    rows = [(d1.bytes, p1.bytes), (d2.bytes, p2.bytes)]
    manager = {"active_device_policies": [{"device_uuid": d.bytes, "policy_uuid": p.bytes}
                                          for d, p in ((d1, p1), (d2, p2))]}
    crosswalk = _manager_policy_crosswalk(rows, set(), {str(p1), str(p2)}, manager)
    assert crosswalk["map_encoding_candidate"] == "network"
    assert len(crosswalk["records"]) == 2
    assert all(not row["device_observed_in_revision"] for row in crosswalk["records"])
    config = map_deployment([("objects", str(p1), "FirewallPolicy", {"name": "policy"}),
                             ("objects", str(p2), "FirewallPolicy", {"name": "other"})], "1", "2")
    evidence = {"maps": {"DEVICE_POLICY_MAP": {"manager_crosswalk": crosswalk}}}
    policies = revision_policy_candidates(config, evidence)
    assert policies[str(d1)][0]["manager_pair_tables"] == ["active_device_policies"]
    assert not policies[str(d1)][0]["deployment_verified"]
    ownership = device_ownership_crosswalk({}, {}, [], policies)
    assert all(row["status"] == "REVISION_MAP_CANDIDATE" for row in ownership)
    assert _manager_policy_crosswalk(rows[:1], set(), {str(p1)}, manager)["status"] == "UNVERIFIED"

    sensor_only = _manager_policy_crosswalk(rows, set(), {str(p1), str(p2)}, {},
                                            {str(d1), str(d2)})
    assert sensor_only["status"] == "MANAGER_DEVICE_ID_CANDIDATE"
    assert all(row["manager_tables"] == [] and row["manager_device_sources"] == ["sensor"]
               for row in sensor_only["records"])


def test_prefilter_rule_paths_require_matching_policy_and_rule_types():
    from fwmigrate.vendors.cisco_ftd.fmc.backup.native_links import NativeLinkCandidates

    policy, rule, target = [str(UUID(f"12345678-1234-4123-8123-{i:012d}")) for i in range(3)]
    candidates = NativeLinkCandidates()
    candidates.observe("PrefilterPolicy", {"ruleSets": [{"rules": [rule]}]}, policy)
    candidates.observe("PrefilterRule", {"sourceZones": [target]}, rule)
    assert candidates.paths()[policy, target] == {"ruleSets[].rules[] -> PrefilterRule.sourceZones[]"}
    wrong = NativeLinkCandidates()
    wrong.observe("FirewallPolicy", {"ruleSets": [{"rules": [rule]}]}, policy)
    wrong.observe("PrefilterRule", {"sourceZones": [target]}, rule)
    assert (policy, target) not in wrong.paths()


def test_policy_map_reference_candidates_are_exported_once_per_edge():
    from io import BytesIO
    from types import SimpleNamespace
    from openpyxl import load_workbook

    from fwmigrate.vendors.cisco_ftd.export.excel import export_ftd_excel

    config = map_deployment([], "1", "2")
    config.source_metadata["policy_map_reference_candidates"] = [{
        "policy_uuid": "synthetic-policy", "target_uuid": "synthetic-target",
        "source_fields": ["basePolicy"], "tables": ["POLICY_OBJECT_MAP"],
    }]
    result = SimpleNamespace(config=config, derived=build_ftd_derived_views(config),
                             validation=SimpleNamespace(issues=[]))
    output = BytesIO()
    export_ftd_excel(result, output)
    output.seek(0)
    book = load_workbook(output, read_only=True, data_only=True)
    try:
        rows = [row for row in book["Native Sources"].values if "policy_map_reference_candidate" in str(row)]
        assert len(rows) == 1 and "synthetic-target" in str(rows[0])
    finally:
        book.close()
