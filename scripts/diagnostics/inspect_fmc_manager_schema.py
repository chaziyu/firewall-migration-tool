"""Opt-in, bounded manager dump schema inventory. Never emit SQL values."""
import argparse
from collections import Counter
import gzip
from hashlib import sha256
import json
from pathlib import Path
import re

from fwmigrate.collection.contracts import CollectionError
from fwmigrate.collection.cisco_ftd.fmc.backup.archive import BackupLimits, BoundedReader, outer_members

_TABLES = frozenset("""
sensor device_policy_ref active_device_policies clustered_devices ng_policy_ref
de_policy_ref firewall_policy_cache firewall_policy_targets firewall_policy_ip_rep
firewall_rules firewall_rule_cache file_rules file_rules_master file_rule_groups
file_rule_groups_master file_type_rule_map file_type_rule_map_master file_rule_group_map
file_rule_group_map_master ssl_rules ssl_rule_cache ssl_policy_actions ssl_versions
rna_policy_rules rna_compliance_policy interfaces interface_pairs interface_modules
domain_control_info security_group EOGroup EOGroupMap
realm_info netmap_info classification_new
""".split())
_COLUMNS = frozenset("""
id uuid name type version device_uuid policy_uuid master_policy_uuid primary_uuid
member_uuid device_id policy_id object_id domain_uuid domain_id parent_id rule_id
rule_name action enabled description data value
""".split())
_MEMBER = re.compile(r"var/tmp/[^/]+/db\.([A-Za-z_][A-Za-z_0-9]{0,79})\.dump\.gz")
_PER_DUMP = 4 * 1024**2
_TOTAL = 128 * 1024**2
_DISCOVERY_PREFIX = 64 * 1024
_DISCOVERY_TOTAL = 32 * 1024**2
_DISCOVERY_COMPRESSED = 4 * 1024**2
_DISCOVERY_COMPRESSED_TOTAL = 64 * 1024**2

_RELATIONSHIPS = frozenset("""
device_policy_ref active_device_policies clustered_devices ng_policy_ref de_policy_ref
firewall_policy_targets firewall_policy_ip_rep firewall_rule_group_map file_type_rule_map
file_type_rule_map_master file_rule_group_map file_rule_group_map_master EOGroupMap
""".split())
_MANAGER_TARGETS = {
    "sensor": "device_identity_evidence", "device_policy_ref": "manager_link_evidence",
    "active_device_policies": "manager_link_evidence", "clustered_devices": "manager_link_evidence",
    "realm_info": "manager_configuration_evidence", "netmap_info": "manager_configuration_evidence",
    "classification_new": "manager_configuration_evidence",
}
_RELATION_COLUMNS = frozenset("""
device_uuid policy_uuid master_policy_uuid primary_uuid member_uuid domain_uuid parent_uuid
policy_id device_id object_id rule_id parent_id
""".split())
_CONFIG_FAMILY = re.compile(
    r"(?:^|_)(?:firewall|policy|policies|rules?|interfaces?|domain|security_group|nat|route|routing|"
    r"vpn|ssl|intrusion|file|dns|identity|sensor|object|objects|network)(?:_|$)", re.I)
_OPERATIONAL = re.compile(r"(?:^|_)(?:event|events|history|stats|statistics|telemetry|cache|health|session|log|logs|feed|feeds)(?:_|$)", re.I)
_SENSITIVE = re.compile(r"(?:password|passwd|secret|credential|private_key|key_store|keystore|token|certificate|cert_store)", re.I)
_INTERNAL = re.compile(r"^(?:sym_|infodb_|rna_|QueryResultsCache|EO(?:Store|ContainerStore|RevisionStore|ImportRevisionStore)|"
                       r"appIdInfo|appTags|tagInfo|geodb_|cpe_software_|partition_key_caches)", re.I)
_PRIVATE_IDENTITY = {"auth_ldap_users", "users", "user_identities", "secondary_login", "sso"}


def schema_dispositions(discovery):
    """Classify discovery results without publishing unknown identifiers or values.

    Family matches are triage only. They never authorize reading rows or mapping
    a manager schema into a selected revision.
    """
    rows = []
    for table, schema in sorted(discovery.get("tables", {}).items()):
        status = schema.get("status", "unavailable")
        columns = schema.get("columns", []) if status == "schema_candidate" else []
        signature = sha256(json.dumps([(c.get("name"), c.get("type")) for c in columns],
                                      separators=(",", ":")).encode()).hexdigest() if columns else None
        if status == "view_candidate":
            category = "VIRTUAL_VIEW"
        elif status != "schema_candidate":
            category = "UNREADABLE_OR_LIMITED"
        elif _SENSITIVE.search(table) or table in _PRIVATE_IDENTITY:
            category = "SENSITIVE_REVIEW_REQUIRED"
        elif table in _RELATIONSHIPS:
            category = "CONFIGURATION_RELATIONSHIP"
        elif table in {"realm_info", "netmap_info", "classification_new"} or (
            table in _TABLES and _CONFIG_FAMILY.search(table)
        ):
            category = "CONFIGURATION_CANDIDATE"
        elif _OPERATIONAL.search(table):
            category = "OPERATIONAL_OR_CACHE"
        elif _INTERNAL.search(table):
            category = "INTERNAL_OR_CATALOG"
        elif _CONFIG_FAMILY.search(table):
            category = "CONFIGURATION_CANDIDATE"
        else:
            category = "UNCLASSIFIED_READABLE"
        target = _MANAGER_TARGETS.get(table) if status == "schema_candidate" else None
        known_columns = [{"name": c.get("name"), "type": c.get("type")} for c in columns
                         if c.get("name") in _COLUMNS | _RELATION_COLUMNS]
        # Only names already present in the fixed reader allowlist are emitted.
        rows.append({"source_role": "MANAGER_SQL_HEADER", "table": table if table in _TABLES else None,
                     "table_fingerprint": sha256(table.encode()).hexdigest(), "signature": signature,
                     "known_columns": known_columns, "other_column_count": len(columns) - len(known_columns),
                     "relationship_hypotheses": [c["name"] for c in known_columns if c["name"] in _RELATION_COLUMNS],
                     "row_cardinality_and_null_shapes": "NOT_INSPECTED",
                     "classification": category, "inspection_status": status,
                     "mapping_status": "EXISTING_MANAGER_EVIDENCE" if target else "NO_REVISION_MAPPING",
                     "target": target, "scope": "MANAGER_UNVERIFIED",
                     "blocker": None if target else "No verified selected-revision mapping"})
    return {"rows": rows, "unique_signatures": len({r["signature"] for r in rows if r["signature"]}),
            "classification_counts": dict(Counter(r["classification"] for r in rows))}


def inspect_schema(raw, table):
    """Read bounded CREATE definitions and INSERT markers without evaluating SQL."""
    if table not in _TABLES or len(raw) > _PER_DUMP:
        return {"status": "excluded"}
    text = raw.decode("latin1")
    name = re.escape(table)
    create = re.search(r"^CREATE TABLE\s+`?" + name + r"`?\s*\((.*?)^\)", text, re.M | re.S | re.I)
    if not create or len(create[1]) > 65536:
        return {"status": "unrecognized_schema"}
    columns = re.findall(r"^\s*`([A-Za-z_][A-Za-z_0-9]{0,79})`\s+([A-Za-z]+)", create[1], re.M)
    if len(columns) > 128:
        return {"status": "column_limit"}
    insert_count = len(re.findall(r"^INSERT INTO\s+`?" + name + r"`?\s", text, re.M | re.I))
    return {"status": "schema_candidate", "columns": [
        {"name": col if col in _COLUMNS else "other", "type": typ.upper()
         if typ.upper() in {"INT", "INTEGER", "BIGINT", "VARCHAR", "TEXT", "BLOB", "BOOLEAN",
                            "TINYINT", "SMALLINT", "DATETIME", "TIMESTAMP", "DOUBLE", "FLOAT"}
         else "other"} for col, typ in columns],
        "insert_statement_candidates": insert_count}


def inspect_manager(path):
    inventory = Counter()
    schemas = {}
    budget = _TOTAL
    with outer_members(path, BackupLimits()) as (archive, entries):
        for name, member in entries:
            match = _MEMBER.fullmatch(name)
            if not match or not member.isreg():
                continue
            table = match[1]
            inventory["dump_members"] += 1
            if table not in _TABLES:
                inventory["unclassified_members"] += 1
                continue
            if table in schemas:
                schemas[table] = {"status": "duplicate_member"}
                continue
            if member.size > _PER_DUMP or budget < _PER_DUMP + 1:
                schemas[table] = {"status": "limit"}
                continue
            stream = archive.extractfile(member)
            if stream is None:
                schemas[table] = {"status": "unavailable"}
                continue
            try:
                with stream, gzip.GzipFile(fileobj=stream) as compressed:
                    raw = compressed.read(_PER_DUMP + 1)
                budget -= len(raw)
                schemas[table] = (inspect_schema(raw, table) if len(raw) <= _PER_DUMP
                                  else {"status": "limit"})
            except (OSError, EOFError):
                schemas[table] = {"status": "invalid_gzip"}
    return {"inventory": dict(inventory), "tables": schemas,
            "expanded_bytes_examined": _TOTAL - budget, "scope": "MANAGER_UNVERIFIED"}


def discover_manager_schemas(path):
    """Inspect bounded CREATE headers only. Never return SQL defaults or row values."""
    tables, counts = {}, Counter()
    budget = _DISCOVERY_TOTAL
    compressed_budget = _DISCOVERY_COMPRESSED_TOTAL
    with outer_members(path, BackupLimits()) as (archive, entries):
        for name, member in entries:
            match = _MEMBER.fullmatch(name)
            if not match or not member.isreg():
                continue
            counts["dump_members"] += 1
            table = match[1]
            if table in tables:
                tables[table] = {"status": "duplicate_member"}
                continue
            if budget < _DISCOVERY_PREFIX or compressed_budget <= 0:
                tables[table] = {"status": "limit"}
                continue
            stream = archive.extractfile(member)
            if stream is None:
                tables[table] = {"status": "unavailable"}
                continue
            bounded = BoundedReader(stream, min(_DISCOVERY_COMPRESSED, compressed_budget))
            try:
                with stream, gzip.GzipFile(fileobj=bounded) as compressed:
                    prefix = compressed.read(_DISCOVERY_PREFIX)
                budget -= len(prefix)
                tables[table] = _discovery_header(prefix, table)
            except CollectionError:
                tables[table] = {"status": "limit"}
            except (OSError, EOFError):
                tables[table] = {"status": "invalid_gzip"}
            finally:
                compressed_budget = max(0, compressed_budget - bounded.total)
    return {"scope": "MANAGER_SCHEMA_UNVERIFIED", "counts": dict(counts),
            "table_statuses": dict(Counter(table["status"] for table in tables.values())),
            "expanded_bytes_examined": _DISCOVERY_TOTAL - budget,
            "compressed_bytes_examined": _DISCOVERY_COMPRESSED_TOTAL - compressed_budget, "tables": tables}


def _discovery_header(prefix, table):
    if len(prefix) > _DISCOVERY_PREFIX or not re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]{0,79}", table):
        return {"status": "excluded"}
    text = prefix.decode("latin1")
    create = re.search(r"^CREATE TABLE\s+`?" + re.escape(table) + r"`?\s*\((.*?)^\)",
                       text, re.M | re.S | re.I)
    if not create or len(create[1]) > _DISCOVERY_PREFIX:
        # MySQL dumps can contain versioned CREATE VIEW statements. Recognize
        # the header only. Never retain the query or its identifiers.
        view = re.search(r"\bCREATE\b[^\r\n;]{0,1024}?\bVIEW\s+`?" + re.escape(table) +
                         r"`?\s+AS\s+", text, re.I)
        if view:
            return {"status": "view_candidate", "in_prior_schema_allowlist": table in _TABLES}
        return {"status": "header_not_observed"}
    columns = re.findall(r"^\s*`([A-Za-z_][A-Za-z_0-9]{0,79})`\s+([A-Za-z]+)", create[1], re.M)
    if len(columns) > 128:
        return {"status": "column_limit"}
    types = {"INT", "INTEGER", "BIGINT", "VARCHAR", "TEXT", "BLOB", "BOOLEAN",
             "TINYINT", "SMALLINT", "DATETIME", "TIMESTAMP", "DOUBLE", "FLOAT"}
    return {"status": "schema_candidate", "in_prior_schema_allowlist": table in _TABLES,
            "columns": [{"name": name, "type": typ.upper() if typ.upper() in types else "other"}
                        for name, typ in columns]}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("archive", type=Path)
    parser.add_argument("--discover", action="store_true", help="Inspect bounded schema headers for all dump tables")
    parser.add_argument("--disposition", action="store_true", help="Classify discovered schema signatures without row data")
    args = parser.parse_args()
    result = (schema_dispositions(discover_manager_schemas(args.archive)) if args.disposition else
              discover_manager_schemas(args.archive) if args.discover else inspect_manager(args.archive))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
