"""Bounded manager-only configuration evidence from known SQL dump tables."""
import re
from collections import Counter
from uuid import UUID

from .backup_archive import BackupLimits
from .backup_sql import parse_table_rows, read_outer_sql_dumps

_FIELDS = {
    "realm_info": (
        "realm_id", "name", "domain_uuid", "type", "timeout_user_sessions_seconds",
        "timeout_guest_sessions_seconds", "timeout_failed_auth_sessions_seconds",
        "shared_ip_auth_timeout_user_sessions_seconds", "active_auth_timeout_user_sessions_seconds",
        "deleted_time",
    ),
    "netmap_info": (
        "netmap_num", "update_interval", "id_conflict_events", "id_conflict_resolution",
        "ioc_enabled", "drop_new_host_events", "use_rna_vuln", "use_thirdparty_vuln",
        "rna_client_app_timeout", "rna_host_timeout", "rna_service_timeout",
    ),
    "classification_new": ("uuid", "class", "name", "priority", "read_only", "ord"),
}
_FILE_FIELDS = {
    "file_rules": ("id", "magic_id", "offset", "rev", "ver"),
    "file_rule_groups": ("id", "group_name"),
    "file_rule_group_map": ("file_rule_id", "group_id"),
    "file_type_rule_map": ("file_type_id", "rule_id"),
}
_FIELDS.update(_FILE_FIELDS)
_REQUIRED = {"realm_info": {"realm_id", "name"}, "netmap_info": {"netmap_num"},
             "classification_new": {"uuid", "name"},
             "file_rules": {"id"}, "file_rule_groups": {"id", "group_name"},
             "file_rule_group_map": {"file_rule_id", "group_id"},
             "file_type_rule_map": {"file_type_id", "rule_id"}}
_TEXT = {"name", "type", "class", "group_name"}
_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_. ()+-]{0,127}")


def _project(table, row):
    result = {}
    for key in _FIELDS[table]:
        value = row.get(key)
        if value is None:
            continue
        if key in {"uuid", "domain_uuid"}:
            try:
                result[key] = str(UUID(value))
            except (ValueError, AttributeError):
                pass
        elif key in _TEXT:
            if _LABEL.fullmatch(value):
                result[key] = value
        elif re.fullmatch(r"-?[0-9]{1,19}", value):
            number = int(value)
            if -(2**63) <= number < 2**63:
                result[key] = number
    return result


def read_manager_settings(path, limits=BackupLimits(), *, outer_index=None):
    """Keep native manager fields separate from selected-revision configuration."""
    dumps = read_outer_sql_dumps(path, set(_FIELDS) - set(_FILE_FIELDS), limits, outer_index=outer_index)
    # File catalogs can be larger than the settings dumps. Keep a separate bound.
    dumps.update(read_outer_sql_dumps(path, set(_FILE_FIELDS), limits, outer_index=outer_index,
                                      max_dump_bytes=8 * 1024**2))
    tables = {}
    for table in _FIELDS:
        raw = dumps.get(table)
        rows = (parse_table_rows(raw, table, required_columns=_REQUIRED[table],
                                 max_bytes=8 * 1024**2 if table in _FILE_FIELDS else 2 * 1024**2,
                                 reject_nul=False) if raw is not None else [])
        records = [_project(table, row) for row in rows]
        omitted = Counter(key for row, projected in zip(rows, records) for key in _FIELDS[table]
                          if row.get(key) is not None and key not in projected)
        tables[table] = {"status": "OBSERVED" if rows else "UNAVAILABLE_OR_NO_PARSED_ROWS",
                         "records": [row for row in records if row],
                         "unprojected_rows": sum(not row for row in records),
                         "unprojected_fields": dict(omitted)}
    return {"scope": "MANAGER_BACKUP_UNVERIFIED_FOR_REVISION", "tables": tables,
            "file_catalog_links": _file_catalog_links(tables)}


def _file_catalog_links(tables):
    """Resolve manager-local IDs only. These links do not establish policy assignment."""
    rules = Counter(row["id"] for row in tables["file_rules"]["records"] if "id" in row)
    groups = {}
    for row in tables["file_rule_groups"]["records"]:
        if "id" in row:
            groups.setdefault(row["id"], []).append(row)

    def status(count):
        return "RESOLVED" if count == 1 else "AMBIGUOUS" if count else "NOT_OBSERVED"

    memberships = []
    for row in tables["file_rule_group_map"]["records"]:
        candidates = groups.get(row.get("group_id"), [])
        memberships.append({**row, "rule_status": status(rules.get(row.get("file_rule_id"), 0)),
                            "group_status": status(len(candidates)),
                            **({"group_name": candidates[0]["group_name"]}
                               if len(candidates) == 1 and "group_name" in candidates[0] else {})})
    types = [{**row, "rule_status": status(rules.get(row.get("rule_id"), 0))}
             for row in tables["file_type_rule_map"]["records"]]
    return {"group_memberships": memberships, "file_type_memberships": types,
            "assignment_verified": False}
