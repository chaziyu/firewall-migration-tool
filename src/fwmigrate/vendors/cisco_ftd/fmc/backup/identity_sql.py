"""Map redacted FMC outer SQL identity inventory onto CiscoFTDConfig.

Preserves source plane isolation: management-plane FMC users and discovered
identities remain distinct from per-device deployment and CLI records.
"""
from __future__ import annotations

from collections import Counter
from typing import Any

from ...model import (
    CiscoFTDFMCUser,
    CiscoFTDRealm,
    CiscoFTDRealmUser,
    CiscoFTDReference,
)

_AUTH_TYPE_LABELS = {
    0: "NA",
    1: "PA",
    2: "AA",
    3: "GA",
    4: "FA",
    5: "VA",
}


def _realm_candidates(deployed_realms, sql_realms):
    """Report name/ID coincidences without treating them as identity links."""
    by_name, by_id = {}, {}
    for index, realm in enumerate(deployed_realms):
        if realm.name:
            by_name.setdefault(realm.name.strip().casefold(), []).append(index)
        native_id = realm.source_attributes.get("realmID")
        if isinstance(native_id, (str, int)) and not isinstance(native_id, bool):
            by_id.setdefault(str(native_id), []).append(index)
    result = []
    sql_ids = Counter(entry.get("realm_id") for entry in sql_realms if type(entry.get("realm_id")) is int)
    for entry in sql_realms:
        rid, name = entry.get("realm_id"), entry.get("name")
        if type(rid) is not int or not isinstance(name, str):
            continue
        matches = {}
        for index in by_name.get(name.strip().casefold(), ()):
            matches.setdefault(index, []).append("NAME")
        for index in by_id.get(str(rid), ()):
            matches.setdefault(index, []).append("NATIVE_ID")
        for index, basis in sorted(matches.items()):
            if len(result) >= 4096:
                return result, True
            realm = deployed_realms[index]
            result.append({"sql_realm_id": rid, "deployment_source_id": realm.source_id,
                           "deployment_context": realm.source_context, "deployment_domain": realm.domain_id,
                           "match_basis": basis, "status": "AMBIGUOUS" if len(matches) > 1 or sql_ids[rid] > 1
                           else "UNVERIFIED_CANDIDATE"})
    return result, False


def apply_identity_inventory(config, inventory: dict[str, Any]) -> None:
    """Populate fmc_users, realms, and realm_users from redacted SQL inventory."""
    if not inventory:
        return
    auth_types = inventory.get("auth_type_mapping") or {}
    realm_candidates, candidates_truncated = _realm_candidates(config.realms, inventory.get("realms") or ())
    realm_by_id: dict[int, dict[str, Any]] = {}
    ambiguous_realm_ids = set()
    for entry in inventory.get("realms") or ():
        rid = entry.get("realm_id")
        if type(rid) is int:
            if rid in realm_by_id:
                ambiguous_realm_ids.add(rid)
            realm_by_id[rid] = entry
    for rid in ambiguous_realm_ids:
        realm_by_id.pop(rid, None)

    # SQL realm IDs and deployment realm IDs belong to different namespaces.
    # Names and numeric IDs alone cannot establish a cross-plane identity.
    resolved_realm_by_sql_id: dict[int, CiscoFTDRealm] = {}
    duplicate_sql_ids = set()
    for entry in inventory.get("realms") or ():
        rid = entry.get("realm_id")
        name = entry.get("name")
        if not name or type(rid) is not int:
            continue
        deleted = bool(entry.get("deleted"))
        created_realm = CiscoFTDRealm(
            name=name,
            source_id=f"fmc-sql:realm:{rid}",
            source_plane="fmc-backup",
            source_context="fmc-management-sql",
            realm_type=entry.get("type"),
            enabled=False if deleted else None,
            source_attributes={
                "source_plane": "fmc_management_sql",
                "origin_table": "db.realm_info",
                "realm_id_sql": rid,
                "sql_deleted": deleted,
                "deleted_time": entry.get("deleted_time"),
                "timeout_user_sessions_seconds": entry.get("timeout_user_sessions_seconds"),
                "timeout_guest_sessions_seconds": entry.get("timeout_guest_sessions_seconds"),
                "timeout_failed_auth_sessions_seconds": entry.get("timeout_failed_auth_sessions_seconds"),
                "shared_ip_auth_timeout_user_sessions_seconds": entry.get("shared_ip_auth_timeout_user_sessions_seconds"),
                "active_auth_timeout_user_sessions_seconds": entry.get("active_auth_timeout_user_sessions_seconds"),
                "last_mod": entry.get("last_mod"),
            },
        )
        config.realms.append(created_realm)
        if type(rid) is int and rid in resolved_realm_by_sql_id:
            duplicate_sql_ids.add(rid)
        if type(rid) is int:
            resolved_realm_by_sql_id[rid] = created_realm
    for rid in duplicate_sql_ids:
        resolved_realm_by_sql_id.pop(rid, None)

    known_role_ids = {
        role.source_id for role in config.fmc_user_roles if role.source_id
    }

    existing_fmc_users = {
        (user.username or "").strip().lower() for user in config.fmc_users if user.username
    }
    for entry in inventory.get("fmc_users") or ():
        username = entry.get("username")
        if not username or username.strip().lower() in existing_fmc_users:
            continue
        existing_fmc_users.add(username.strip().lower())
        auth_type_id = entry.get("auth_type_id")
        auth_info = auth_types.get(auth_type_id) if type(auth_type_id) is int else None
        auth_label = (
            auth_info.get("name")
            if isinstance(auth_info, dict) and auth_info.get("name")
            else _AUTH_TYPE_LABELS.get(auth_type_id)
            if type(auth_type_id) is int
            else None
        )
        ldap_sources = entry.get("ldap_auth_source_uuids") or []
        external_role_uuids = entry.get("external_role_uuids") or []
        role_refs = [
            CiscoFTDReference(source_id=role_uuid, name=role_uuid, source_type="FMCExternalRole")
            for role_uuid in external_role_uuids
            if role_uuid in known_role_ids
        ]
        # In FMC's users table, active=0 is normal/enabled and active=1 is inactive/disabled;
        # deleted=1 also indicates inactive. Preserve raw active_raw for transparency.
        deleted = bool(entry.get("deleted"))
        active_raw = entry.get("active_raw")
        enabled = False if deleted else (active_raw == 0 if type(active_raw) is int else None)
        auth_source = (
            CiscoFTDReference(source_id=ldap_sources[0], name=ldap_sources[0], source_type="ExternalAuthLDAP")
            if ldap_sources
            else None
        )
        config.fmc_users.append(CiscoFTDFMCUser(
            name=username,
            username=username,
            source_id=entry.get("uuid") or (f"fmc-sql:user:{entry['id']}" if entry.get("id") is not None else None),
            source_plane="fmc-backup",
            enabled=enabled,
            authentication_type=auth_label or (str(auth_type_id) if auth_type_id is not None else None),
            authentication_source=auth_source,
            roles=role_refs or None,
            source_attributes={
                "source_plane": "fmc_management_sql",
                "origin_table": "db.users+EOStore",
                "user_id": entry.get("id"),
                "active_raw": active_raw,
                "deleted": deleted,
                "cli_priv": entry.get("cli_priv"),
                "primary_group_uuid": entry.get("primary_group_uuid"),
                "external_role_uuids": external_role_uuids,
                "external_updated": bool(entry.get("external_updated")),
                "domain_uuids": entry.get("domain_uuids") or [],
                "permission_domain_uuids": entry.get("permission_domain_uuids") or [],
                "ldap_auth_source_uuids": ldap_sources,
                "email": entry.get("email"),
                "real_name": entry.get("real_name"),
                "time_zone": entry.get("time_zone"),
                "last_login": entry.get("last_login"),
                "last_login_remote_ip": entry.get("last_login_remote_ip"),
                "failed_login": entry.get("failed_login"),
                "last_changed": entry.get("last_changed"),
                "failed_attempts": entry.get("failed_attempts"),
                "max_failed_attempts": entry.get("max_failed_attempts"),
                "min_password_length": entry.get("min_password_length"),
                "password_configured": bool(entry.get("password_configured")),
            },
        ))

    for entry in inventory.get("user_identities") or ():
        username = entry.get("username")
        if not username:
            continue
        rid = entry.get("realm_id")
        realm_meta = realm_by_id.get(rid) if type(rid) is int else None
        target_realm = resolved_realm_by_sql_id.get(rid) if type(rid) is int else None
        realm_name = (
            target_realm.name
            if target_realm is not None and target_realm.name
            else realm_meta.get("name")
            if realm_meta
            else f"realm-{rid}"
        )
        realm_source_id = (
            target_realm.source_id
            if target_realm is not None and target_realm.source_id
            else f"fmc-sql:realm:{rid}"
        )
        sync_status = entry.get("sync_status")
        config.realm_users.append(CiscoFTDRealmUser(
            name=username,
            username=username,
            source_id=f"fmc-sql:identity:{rid}:{entry.get('id') if entry.get('id') is not None else username}",
            source_plane="fmc-backup",
            source_context="fmc-management-sql",
            domain_id=target_realm.domain_id if target_realm is not None else None,
            device_id=target_realm.device_id if target_realm is not None else None,
            realm=CiscoFTDReference(
                source_id=realm_source_id,
                name=realm_name,
                source_type="IdentityRealm",
            ),
            external_id=entry.get("ldap_uuid"),
            synchronized=(sync_status == "synchronized") if sync_status else None,
            for_policy=entry.get("for_policy"),
            last_synced=entry.get("last_updated"),
            source_attributes={
                "source_plane": "fmc_management_sql",
                "origin_table": "db.user_identities",
                "realm_id_sql": rid,
                "realm_name": realm_name,
                "realm_type": realm_meta.get("type") if realm_meta else None,
                "sync_status": sync_status,
                "first_name": entry.get("first_name"),
                "last_name": entry.get("last_name"),
                "email": entry.get("email"),
                "dept": entry.get("dept"),
                "common_name": entry.get("common_name"),
                "has_login": entry.get("has_login"),
                "has_authoritative_login": entry.get("has_authoritative_login"),
                "deleted": entry.get("deleted"),
                "permanent": entry.get("permanent"),
                "last_seen": entry.get("last_seen"),
            },
        ))

    config.source_metadata["identity_sql_evidence"] = {
        "source_plane": "fmc_management_sql",
        "tables_present": inventory.get("tables_present") or [],
        "fmc_user_count": len(inventory.get("fmc_users") or ()),
        "realm_count": len(inventory.get("realms") or ()),
        "realm_candidates": realm_candidates,
        "realm_candidates_truncated": candidates_truncated,
        "user_identity_count": len(inventory.get("user_identities") or ()),
        "security_groups": inventory.get("security_groups") or [],
        "auth_type_mapping": auth_types,
        "permissions_summary": inventory.get("permissions_summary"),
        "empty_or_optional_tables": inventory.get("empty_or_optional_tables") or {},
    }
