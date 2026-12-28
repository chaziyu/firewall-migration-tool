from scripts.diagnostics.inspect_fmc_manager_schema import _discovery_header, inspect_schema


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
