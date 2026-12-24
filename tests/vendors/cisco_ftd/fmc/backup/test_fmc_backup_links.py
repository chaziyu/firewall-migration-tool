import sqlite3
from uuid import UUID

from fwmigrate.collection.cisco_ftd.fmc.backup_links import _decode, read_revision_links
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
    from fwmigrate.collection.cisco_ftd.fmc.backup_links import _device_policy_evidence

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
