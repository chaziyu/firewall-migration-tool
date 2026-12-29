"""Read-only, secret-redacting outer SQL inventory for FMC users, realms & identities.

Never executes SQL and never returns raw password hashes, auth_data blobs, or tokens.
"""
from __future__ import annotations

from datetime import datetime, timezone
from ipaddress import ip_address
import json
import re
from typing import Any
from uuid import UUID

from .backup_archive import BackupLimits
from .backup_sql import parse_table_rows, read_outer_sql_dumps

_MAX_DUMP = 2 * 1024**2
_MAX_USERS = 4096
_MAX_IDENTITIES = 10000
_SAFE_TEXT = re.compile(r"[^\x00-\x1f\x7f]{1,255}")

_IDENTITY_TABLES = frozenset({
    "users",
    "EOStore",
    "auth_ldap_users",
    "user_last_login",
    "EOPermissions",
    "realm_info",
    "user_identities",
    "authentication_type_mapping",
    "security_group",
    "EOGroup",
    "EOGroupMap",
    "sso",
    "AD_Collectors",
    "secondary_login",
    "dbx_rua_user",
})

_EMPTY_CANDIDATES = (
    "EOGroup",
    "EOGroupMap",
    "sso",
    "AD_Collectors",
    "secondary_login",
    "dbx_rua_user",
)


def _clean_str(value: Any, *, max_len: int = 255) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or len(text) > max_len or not _SAFE_TEXT.fullmatch(text):
        return None
    return text


def _safe_int(value: Any) -> int | None:
    if type(value) is int:
        return value
    if isinstance(value, str) and re.fullmatch(r"[-+]?[0-9]{1,12}", value.strip()):
        return int(value.strip())
    return None


def _safe_uuid(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        return str(UUID(value.strip()))
    except ValueError:
        return None


def _iso_epoch(value: Any) -> str | None:
    ts = _safe_int(value)
    if ts is None or ts <= 0 or ts > 4_102_444_800:  # 2100-01-01
        return None
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat().replace("+00:00", "Z")


def _safe_ip(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        return str(ip_address(value.strip()))
    except ValueError:
        return None


def _safe_keys(value: Any, *, max_items: int = 64) -> list[str]:
    if not isinstance(value, dict):
        return []
    out = []
    for key in list(value.keys())[:max_items]:
        if isinstance(key, str) and (cleaned := _clean_str(key, max_len=128)):
            out.append(cleaned)
    return out


def _parse_users(raw: bytes) -> list[dict[str, Any]]:
    rows = parse_table_rows(
        raw,
        "users",
        required_columns={"id", "name"},
        max_bytes=_MAX_DUMP,
        max_rows=_MAX_USERS,
        reject_nul=False,
    )
    out = []
    for row in rows:
        uid = _safe_int(row.get("id"))
        name = _clean_str(row.get("name"))
        if not name:
            continue
        # Redact auth_data strictly to presence-only boolean at parse time.
        raw_auth = row.get("auth_data")
        password_configured = bool(raw_auth) and str(raw_auth).upper() != "NULL"
        active_flag = _safe_int(row.get("active"))
        deleted_flag = _safe_int(row.get("deleted"))
        out.append({
            "id": uid,
            "uuid": _safe_uuid(row.get("uuid")),
            "username": name,
            "email": _clean_str(row.get("email")) if (row.get("email") or "").lower() != "none" else None,
            "real_name": _clean_str(row.get("real_name")),
            "active_raw": active_flag,
            "deleted": bool(deleted_flag) if deleted_flag is not None else False,
            "user_type": _safe_int(row.get("type")),
            "auth_type_id": _safe_int(row.get("auth_type")),
            "primary_group_uuid": _safe_uuid(row.get("primary_group")),
            "time_zone": _clean_str(row.get("time_zone"), max_len=64),
            "last_login": _iso_epoch(row.get("last_login")),
            "failed_login": _iso_epoch(row.get("failed_login")),
            "last_changed": _iso_epoch(row.get("last_changed")),
            "failed_attempts": _safe_int(row.get("failed_attempts")),
            "max_failed_attempts": _safe_int(row.get("max_failed_attempts")),
            "min_password_length": _safe_int(row.get("min_password_length")),
            "password_configured": password_configured,
        })
    return out


def _parse_eostore_users(raw: bytes) -> dict[str, dict[str, Any]]:
    """Extract only safe admin metadata from EOStore JSON blobs; drop auth_data."""
    rows = parse_table_rows(
        raw,
        "EOStore",
        required_columns={"uuid", "type", "data"},
        max_bytes=_MAX_DUMP,
        max_rows=_MAX_USERS,
        reject_nul=False,
    )
    out: dict[str, dict[str, Any]] = {}
    for row in rows:
        data_raw = row.get("data")
        if not isinstance(data_raw, str) or len(data_raw) > 256 * 1024:
            continue
        try:
            obj = json.loads(data_raw)
        except ValueError:
            continue
        if not isinstance(obj, dict):
            continue
        name = _clean_str(obj.get("name"))
        uuid = _safe_uuid(row.get("uuid")) or _safe_uuid(obj.get("uuid"))
        key = uuid or name
        if not key:
            continue
        # Only retain safe metadata; never copy auth_data or preferences blobs.
        out[key] = {
            "uuid": uuid,
            "username": name,
            "cli_priv": _safe_int(obj.get("cli_priv")),
            "external_updated": bool(_safe_int(obj.get("EXTERNAL_UPDATED"))),
            "external_role_uuids": _safe_keys(obj.get("external_roles")),
            "domain_uuids": _safe_keys(obj.get("domains")),
            "permission_domain_uuids": _safe_keys(obj.get("permissions")),
            "password_configured": bool(obj.get("auth_data")),
        }
    return out


def _parse_auth_ldap_users(raw: bytes) -> dict[str, list[str]]:
    """Map username -> list of auth UUIDs from db.auth_ldap_users."""
    rows = parse_table_rows(
        raw,
        "auth_ldap_users",
        max_bytes=_MAX_DUMP,
        max_rows=512,
        reject_nul=False,
    )
    user_sources: dict[str, list[str]] = {}
    for row in rows:
        values = [v for v in row.values() if isinstance(v, str)]
        if len(values) < 2:
            continue
        auth_uuid = _safe_uuid(values[0])
        names_csv = values[1]
        if not auth_uuid:
            continue
        for token in names_csv.split(","):
            uname = _clean_str(token)
            if uname:
                user_sources.setdefault(uname, []).append(auth_uuid)
    return user_sources


def _parse_last_logins(raw: bytes) -> dict[int, dict[str, Any]]:
    rows = parse_table_rows(
        raw,
        "user_last_login",
        required_columns={"user_id", "last_login_time"},
        max_bytes=_MAX_DUMP,
        max_rows=_MAX_USERS,
        reject_nul=False,
    )
    out: dict[int, dict[str, Any]] = {}
    for row in rows:
        uid = _safe_int(row.get("user_id"))
        if uid is None:
            continue
        out[uid] = {
            "last_login_time": _iso_epoch(row.get("last_login_time")),
            "remote_host_ip": _safe_ip(row.get("remote_host_ip")),
        }
    return out


def _parse_permissions_summary(raw: bytes) -> dict[str, Any]:
    rows = parse_table_rows(
        raw,
        "EOPermissions",
        required_columns={"uuid", "domain_id"},
        max_bytes=_MAX_DUMP,
        max_rows=10000,
        reject_nul=False,
    )
    domains = sorted({d for r in rows if (d := _safe_uuid(r.get("domain_id")))})
    groups = sorted({g for r in rows if (g := _safe_uuid(r.get("gid")))})
    return {
        "row_count": len(rows),
        "domain_count": len(domains),
        "group_uuid_count": len(groups),
        "group_uuids": groups[:32],
    }


def _parse_realms(raw: bytes) -> list[dict[str, Any]]:
    rows = parse_table_rows(
        raw,
        "realm_info",
        required_columns={"realm_id", "name", "type"},
        max_bytes=_MAX_DUMP,
        max_rows=512,
        reject_nul=False,
    )
    out = []
    for row in rows:
        rid = _safe_int(row.get("realm_id"))
        name = _clean_str(row.get("name"))
        if rid is None or not name:
            continue
        deleted_time = _safe_int(row.get("deleted_time")) or 0
        out.append({
            "realm_id": rid,
            "name": name,
            "type": _clean_str(row.get("type"), max_len=64),
            "deleted": deleted_time > 0,
            "deleted_time": _iso_epoch(deleted_time) if deleted_time > 0 else None,
            "timeout_user_sessions_seconds": _safe_int(row.get("timeout_user_sessions_seconds")),
            "timeout_guest_sessions_seconds": _safe_int(row.get("timeout_guest_sessions_seconds")),
            "timeout_failed_auth_sessions_seconds": _safe_int(row.get("timeout_failed_auth_sessions_seconds")),
            "active_auth_timeout_user_sessions_seconds": _safe_int(row.get("active_auth_timeout_user_sessions_seconds")),
            "shared_ip_auth_timeout_user_sessions_seconds": _safe_int(row.get("shared_ip_auth_timeout_user_sessions_seconds")),
            "last_mod": _clean_str(row.get("last_mod"), max_len=64),
        })
    return out


def _parse_user_identities(raw: bytes) -> list[dict[str, Any]]:
    rows = parse_table_rows(
        raw,
        "user_identities",
        required_columns={"realm_id", "username"},
        max_bytes=_MAX_DUMP,
        max_rows=_MAX_IDENTITIES,
        reject_nul=False,
    )
    out = []
    for row in rows:
        rid = _safe_int(row.get("realm_id"))
        uname = _clean_str(row.get("username"))
        if rid is None or not uname:
            continue
        deleted = bool(_safe_int(row.get("deleted")))
        for_policy = bool(_safe_int(row.get("for_policy")))
        sync_status = _clean_str(row.get("sync_status"), max_len=32)
        out.append({
            "realm_id": rid,
            "id": _safe_int(row.get("id")),
            "username": uname,
            "first_name": _clean_str(row.get("first_name"), max_len=128),
            "last_name": _clean_str(row.get("last_name"), max_len=128),
            "email": _clean_str(row.get("email"), max_len=128),
            "dept": _clean_str(row.get("dept"), max_len=255),
            "common_name": _clean_str(row.get("common_name"), max_len=255),
            "ldap_uuid": _safe_uuid(row.get("ldap_uuid")),
            "sync_status": sync_status,
            "for_policy": for_policy,
            "has_login": bool(_safe_int(row.get("has_login"))),
            "has_authoritative_login": bool(_safe_int(row.get("has_authoritative_login"))),
            "deleted": deleted,
            "permanent": bool(_safe_int(row.get("permanent"))),
            "last_seen": _iso_epoch(row.get("last_seen")),
            "last_updated": _iso_epoch(row.get("last_updated")),
        })
    return out


def _parse_auth_type_mapping(raw: bytes) -> dict[int, dict[str, str]]:
    rows = parse_table_rows(
        raw,
        "authentication_type_mapping",
        required_columns={"id", "name"},
        max_bytes=_MAX_DUMP,
        max_rows=64,
        reject_nul=False,
    )
    out = {}
    for row in rows:
        tid = _safe_int(row.get("id"))
        name = _clean_str(row.get("name"), max_len=32)
        if tid is not None and name:
            out[tid] = {
                "name": name,
                "description": _clean_str(row.get("description"), max_len=128) or "",
            }
    return out


def _parse_security_groups(raw: bytes) -> list[dict[str, Any]]:
    rows = parse_table_rows(
        raw,
        "security_group",
        required_columns={"id", "name"},
        max_bytes=_MAX_DUMP,
        max_rows=4096,
        reject_nul=False,
    )
    out = []
    for row in rows:
        name = _clean_str(row.get("name"), max_len=128)
        if not name:
            continue
        out.append({
            "id": _safe_int(row.get("id")),
            "name": name,
            "description": _clean_str(row.get("description"), max_len=255),
            "tag": _safe_int(row.get("tag")),
            "tag_type": _clean_str(row.get("tag_type"), max_len=32),
            "deleted": bool(_safe_int(row.get("deleted"))),
        })
    return out


def parse_identity_dumps(dumps: dict[str, bytes]) -> dict[str, Any]:
    """Parse allowlisted outer SQL dumps into redacted identity inventory."""
    users = _parse_users(dumps["users"]) if "users" in dumps else []
    eostore = _parse_eostore_users(dumps["EOStore"]) if "EOStore" in dumps else {}
    ldap_map = _parse_auth_ldap_users(dumps["auth_ldap_users"]) if "auth_ldap_users" in dumps else {}
    last_logins = _parse_last_logins(dumps["user_last_login"]) if "user_last_login" in dumps else {}
    permissions_summary = (
        _parse_permissions_summary(dumps["EOPermissions"]) if "EOPermissions" in dumps else None
    )
    realms = _parse_realms(dumps["realm_info"]) if "realm_info" in dumps else []
    user_identities = (
        _parse_user_identities(dumps["user_identities"]) if "user_identities" in dumps else []
    )
    auth_types = (
        _parse_auth_type_mapping(dumps["authentication_type_mapping"])
        if "authentication_type_mapping" in dumps
        else {}
    )
    security_groups = (
        _parse_security_groups(dumps["security_group"]) if "security_group" in dumps else []
    )

    merged_users = []
    for user in users:
        extra = eostore.get(user["uuid"] or "") or eostore.get(user["username"]) or {}
        login_info = last_logins.get(user["id"]) if user["id"] is not None else None
        merged = {
            **user,
            "cli_priv": extra.get("cli_priv"),
            "external_updated": extra.get("external_updated", False),
            "external_role_uuids": extra.get("external_role_uuids", []),
            "domain_uuids": extra.get("domain_uuids", []),
            "permission_domain_uuids": extra.get("permission_domain_uuids", []),
            "ldap_auth_source_uuids": ldap_map.get(user["username"], []),
            "last_login_remote_ip": login_info.get("remote_host_ip") if login_info else None,
            "password_configured": bool(
                user["password_configured"] or extra.get("password_configured")
            ),
        }
        merged_users.append(merged)

    empty_tables = {}
    for table in _EMPTY_CANDIDATES:
        if table in dumps:
            empty_tables[table] = len(
                parse_table_rows(dumps[table], table, max_bytes=_MAX_DUMP, max_rows=10, reject_nul=False)
            )
        else:
            empty_tables[table] = None

    return {
        "source_plane": "fmc_management_sql",
        "fmc_users": merged_users,
        "realms": realms,
        "user_identities": user_identities,
        "auth_type_mapping": auth_types,
        "security_groups": security_groups,
        "permissions_summary": permissions_summary,
        "ldap_admin_mappings": ldap_map,
        "empty_or_optional_tables": empty_tables,
        "tables_present": sorted(dumps.keys()),
    }


def read_identity_inventory(path, limits: BackupLimits = BackupLimits(), *, outer_index=None) -> dict[str, Any]:
    dumps = read_outer_sql_dumps(
        path,
        _IDENTITY_TABLES,
        limits,
        outer_index=outer_index,
        max_dump_bytes=_MAX_DUMP,
    )
    return parse_identity_dumps(dumps) if dumps else {}
