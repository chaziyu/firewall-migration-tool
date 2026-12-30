import gzip
from io import BytesIO
import tarfile

from scripts.diagnostics.inspect_fmc_manager_schema import (
    discover_manager_schemas, inspect_schema,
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
