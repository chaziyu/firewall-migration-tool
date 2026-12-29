import io
import json
import sqlite3
import tarfile

import pytest

from fwmigrate.collection.checkpoint.backup_archive import read_checkpoint_backup
from fwmigrate.collection.checkpoint.backup_native_evidence import native_member
from fwmigrate.collection.checkpoint.backup_sqlite_evidence import NativeSQLiteError, read_native_sqlite

HOST = "20000000-0000-0000-0000-000000000001"
RULE = "30000000-0000-0000-0000-000000000001"
BASE = "40000000-0000-0000-0000-000000000001"
POLICY = "50000000-0000-0000-0000-000000000001"


def _database():
    db = sqlite3.connect(":memory:")
    db.executescript("""
        CREATE TABLE __SGen_host_struct (uuid TEXT, name TEXT, ip_address TEXT, RawBlob TEXT);
        CREATE TABLE __SGen_rule_struct (uuid TEXT, name TEXT, disabled INTEGER);
        CREATE TABLE __SGen_rulebase_struct (uuid TEXT, name TEXT, id INTEGER);
        CREATE TABLE __SGen_policy_struct (uuid TEXT, name TEXT, id INTEGER);
        CREATE TABLE __SGen_rule_struct_src_srcs (object_id TEXT, "index" INTEGER, value TEXT);
        CREATE TABLE __SGen_rulebase_struct_rules (object_id TEXT, "index" INTEGER, value TEXT);
        CREATE TABLE __SGen_policy_struct_rulebases (object_id TEXT, "index" INTEGER, value TEXT);
        CREATE TABLE __SGen_policy_struct_required_clobs (object_id TEXT, "index" INTEGER, value INTEGER);
        CREATE TABLE __SGen_rulebase_struct_active_clob_type_mask (object_id TEXT, "index" INTEGER, value INTEGER);
        CREATE TABLE __SGen_up_global_general_settings_struct (uuid TEXT, name TEXT, browse_time_enabled INTEGER);
        CREATE TABLE __SGen_up_global_general_settings_struct_browse_time_non_viewable_content_type_array
            (object_id TEXT, "index" INTEGER, value TEXT);
        CREATE TABLE __SGen_implied_rule_struct (rule_id INTEGER, name TEXT, action TEXT);
        CREATE TABLE __SGen_implied_rule_struct_src (object_id INTEGER, "index" INTEGER, value TEXT);
        CREATE TABLE __SGen_unknown_struct (uuid TEXT, RawBlob TEXT);
    """)
    db.execute("INSERT INTO __SGen_host_struct VALUES (?, 'host', '192.0.2.1', 'never-export')", (HOST,))
    db.execute("INSERT INTO __SGen_rule_struct VALUES (?, 'rule', 0)", (RULE,))
    db.execute("INSERT INTO __SGen_rulebase_struct VALUES (?, 'layer', 1)", (BASE,))
    db.execute("INSERT INTO __SGen_policy_struct VALUES (?, 'policy', 2)", (POLICY,))
    db.executemany("INSERT INTO __SGen_rule_struct_src_srcs VALUES (?, ?, ?)",
                   [(RULE, 2, HOST), (RULE, 1, HOST)])
    db.execute("INSERT INTO __SGen_rulebase_struct_rules VALUES (?, 3, ?)", (BASE, RULE))
    db.execute("INSERT INTO __SGen_policy_struct_rulebases VALUES (?, 0, ?)", (POLICY, BASE))
    db.execute("INSERT INTO __SGen_policy_struct_required_clobs VALUES (?, 2, 1)", (POLICY,))
    db.execute("INSERT INTO __SGen_rulebase_struct_active_clob_type_mask VALUES (?, 0, 1036)", (BASE,))
    db.execute("INSERT INTO __SGen_up_global_general_settings_struct VALUES ('1', 'Global', 1)")
    db.execute("INSERT INTO __SGen_up_global_general_settings_struct_browse_time_non_viewable_content_type_array "
               "VALUES ('1', 2, 'text/html')")
    db.execute("INSERT INTO __SGen_implied_rule_struct VALUES (7, 'implied', 'accept')")
    db.executemany("INSERT INTO __SGen_implied_rule_struct_src VALUES (7, ?, ?)",
                   [(0, "192.0.2.1 - 192.0.2.5"), (1, "never-export")])
    db.execute("INSERT INTO __SGen_unknown_struct VALUES (?, 'never-export')", (HOST,))
    db.commit()
    result = db.serialize()
    db.close()
    return result


def test_sqlite_candidates_preserve_links_and_local_implied_identity():
    rows, counts = read_native_sqlite(_database(), 100, 100)
    rule = next(r for r in rows if r.get("uid") == RULE)
    assert rule["reference_candidates"]["source"] == [
        {"uid": HOST, "source_index": 1}, {"uid": HOST, "source_index": 2}]
    assert rule["placement_candidates"] == [{"rulebase_uid": BASE, "source_index": 3}]
    policy = next(r for r in rows if r.get("uid") == POLICY)
    assert policy["reference_candidates"]["rulebases"][0]["uid"] == BASE
    assert policy["source_values"]["required_clobs"] == [{"value": 1, "source_index": 2}]
    base = next(r for r in rows if r.get("uid") == BASE)
    assert base["source_values"]["active_clob_type_mask"] == [{"value": 1036, "source_index": 0}]
    global_settings = next(r for r in rows if r.get("source_class") == "global-application-settings")
    assert global_settings["uid"] is None and global_settings["source_identity"] == {"local_id": "1"}
    assert global_settings["source_values"]["browse_time_non_viewable_content_type_array"] == [
        {"value": "text/html", "source_index": 2}]
    assert rule["policy_placement_candidates"] == [{
        "policy_uid": POLICY, "rulebase_uid": BASE, "rulebase_index": 0, "rule_index": 3}]
    implied = next(r for r in rows if r.get("source_class") == "implied-rule")
    assert implied["uid"] is None and implied["source_identity"] == {"rule_id": 7}
    assert implied["source_values"]["source"][0]["value"] == "192.0.2.1 - 192.0.2.5"
    coverage = rows[-1]
    assert coverage["source_fields"]["unmapped_tables"] == [{"source_table": "__SGen_unknown_struct", "rows": 1}]
    assert counts["unresolved_implied_links"] == 1
    assert "never-export" not in json.dumps(rows)


def test_sqlite_limits_and_invalid_input():
    for data, budget, refs in ((b"not sqlite", 100, 100), (_database(), 1, 100), (_database(), 100, 0)):
        with pytest.raises(NativeSQLiteError):
            read_native_sqlite(data, budget, refs)


def test_sqlite_inline_paths_and_cycles_are_bounded():
    nested_base = "40000000-0000-0000-0000-000000000002"
    nested_rule = "30000000-0000-0000-0000-000000000002"
    db = sqlite3.connect(":memory:")
    db.deserialize(_database())
    db.execute("ALTER TABLE __SGen_rule_struct ADD COLUMN inline_layer TEXT")
    db.execute("UPDATE __SGen_rule_struct SET inline_layer=?", (nested_base,))
    db.execute("INSERT INTO __SGen_rule_struct VALUES (?, 'nested', 0, ?)", (nested_rule, BASE))
    db.execute("INSERT INTO __SGen_rulebase_struct VALUES (?, 'nested layer', 3)", (nested_base,))
    db.execute("INSERT INTO __SGen_rulebase_struct_rules VALUES (?, 0, ?)", (nested_base, nested_rule))
    db.commit()
    rows, counts = read_native_sqlite(db.serialize(), 100, 100)
    db.close()
    rule = next(r for r in rows if r.get("uid") == nested_rule)
    assert rule["policy_placement_candidates"][0]["parent_rule_uids"] == [RULE]
    assert counts["cyclic_or_depth_limited_paths"] == 1


def test_sqlite_archive_reader_preserves_source_scope():
    path = "var/opt/CPsuite-R80.30/fw1/database/local.upDB.sqlite"
    assert native_member(path)[2] == "sqlite-updb"
    assert native_member(path.replace("database/", "database/old/")) is None
    raw = io.BytesIO()
    objects = f"""(
 :network_objects (
  : (
   :AdminInfo ( :chkpf_uid ({HOST}) )
   :name (host)
   :type (host)
  )
 )
 :services ( )
)""".encode()
    with tarfile.open(fileobj=raw, mode="w:gz") as archive:
        for name, data in (("config/db/initial", b"# Generated by /bin/confd\nmachine:hostname example\n"),
                           (path, _database()),
                           ("var/opt/CPsuite-R80.30/fw1/conf/objects_5_0.C", objects)):
            member = tarfile.TarInfo(name)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    raw.seek(0)
    bundle = json.loads(read_checkpoint_backup(raw).source_text)
    evidence = next(r["data"]["objects"] for r in bundle["responses"] if r["command"] == "backup/native-evidence")
    rule = next(r for r in evidence if r.get("uid") == RULE)
    assert rule["native_scope_number"] == 1
    assert rule["semantics"] == "native-sqlite-scope-and-revision-unverified"
    host = next(r for r in evidence if r.get("uid") == HOST and r.get("source_table") == "__SGen_host_struct")
    assert host["native_text_uid_comparison"]["candidate_count"] == 1
    assert "never-export" not in json.dumps(bundle)
