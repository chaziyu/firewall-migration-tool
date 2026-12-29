import gzip
from io import BytesIO
import tarfile

from scripts.diagnostics.inspect_fmc_manager_schema import (
    _discovery_header, discover_manager_schemas, inspect_schema, schema_dispositions,
)


def test_manager_schema_inventory_never_returns_values_or_unknown_names():
    raw = b"""CREATE TABLE `device_policy_ref` (
  `device_uuid` binary(16),
  `policy_uuid` varchar(36),
  `private_field` text
) ENGINE=InnoDB;
INSERT INTO `device_policy_ref` VALUES ('synthetic-secret','synthetic-id','secret');
"""
    result = inspect_schema(raw, "device_policy_ref")
    assert result["status"] == "schema_candidate"
    assert result["columns"][2]["name"] == "other"
    assert result["insert_statement_candidates"] == 1
    assert "synthetic" not in str(result)
    assert "private_field" not in str(result)
    assert inspect_schema(raw, "unknown")["status"] == "excluded"


def test_discovery_returns_schema_without_defaults_or_rows():
    raw = b"""CREATE TABLE `new_family` (
  `id` int,
  `credential` text DEFAULT 'synthetic-secret'
) ENGINE=InnoDB;
INSERT INTO `new_family` VALUES (1,'synthetic-value');
"""
    result = _discovery_header(raw, "new_family")
    assert result["status"] == "schema_candidate"
    assert not result["in_prior_schema_allowlist"]
    assert [col["name"] for col in result["columns"]] == ["id", "credential"]
    assert "synthetic" not in str(result)
    assert _discovery_header(raw, "../bad")["status"] == "excluded"


def test_discovery_classifies_versioned_views_without_retaining_query():
    raw = b"/*!50001 CREATE ALGORITHM=UNDEFINED VIEW `sample_view` AS SELECT 'synthetic-secret' */;"
    result = _discovery_header(raw, "sample_view")
    assert result["status"] == "view_candidate"
    disposition = schema_dispositions({"tables": {"sample_view": result}})
    row, = disposition["rows"]
    assert row["classification"] == "VIRTUAL_VIEW"
    assert row["mapping_status"] == "NO_REVISION_MAPPING"
    assert "synthetic-secret" not in str(disposition)
    assert _discovery_header(raw, "different_view")["status"] == "header_not_observed"


def test_discovery_reads_bounded_prefix_of_large_member(tmp_path, monkeypatch):
    raw = gzip.compress(b"CREATE TABLE `sample2` (\n  `id` int\n) ENGINE=InnoDB;\n")
    path = tmp_path / "backup.tar"
    with tarfile.open(path, "w") as archive:
        entry = tarfile.TarInfo("var/tmp/test/db.sample2.dump.gz")
        entry.size = len(raw)
        archive.addfile(entry, BytesIO(raw))
    monkeypatch.setattr("scripts.diagnostics.inspect_fmc_manager_schema._PER_DUMP", 1)
    assert discover_manager_schemas(path)["tables"]["sample2"]["status"] == "schema_candidate"
    monkeypatch.setattr("scripts.diagnostics.inspect_fmc_manager_schema._DISCOVERY_COMPRESSED", 8)
    assert discover_manager_schemas(path)["tables"]["sample2"]["status"] == "limit"
