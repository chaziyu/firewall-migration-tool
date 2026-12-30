from __future__ import annotations

import json

from fwmigrate.collection.cisco_ftd.fmc.backup.identity import parse_identity_dumps

CANARY_HASH = "CANARY_HASH_SECRET_999"
CANARY_EO_AUTH = "CANARY_EOSTORE_AUTH_888"
CANARY_SSO_TOKEN = "CANARY_SSO_TOKEN_777"


def _sql_users() -> bytes:
    return (
        "CREATE TABLE `users` (\n"
        "  `id` int(10),\n"
        "  `name` varchar(255),\n"
        "  `email` varchar(255),\n"
        "  `real_name` varchar(255),\n"
        "  `active` int(10),\n"
        "  `type` int(10),\n"
        "  `last_login` int(10),\n"
        "  `failed_login` int(10),\n"
        "  `last_changed` int(10),\n"
        "  `failed_attempts` int(10),\n"
        "  `max_failed_attempts` int(10),\n"
        "  `auth_type` int(10),\n"
        "  `auth_data` blob,\n"
        "  `deleted` tinyint(1),\n"
        "  `primary_group` varchar(36),\n"
        "  `uuid` varchar(36),\n"
        "  `min_password_length` int(10),\n"
        "  `time_zone` varchar(255)\n"
        ");\n"
        "INSERT INTO `users` VALUES "
        f"(1,'admin','none',NULL,0,1,1700000000,0,1690000000,0,0,4,'{CANARY_HASH}',0,"
        "'11111111-1111-1111-1111-111111111111','22222222-2222-2222-2222-222222222222',12,'UTC'),"
        "(1001,'ext-ops','ops@example.test','Ops User',0,1,1700000100,0,1690000100,0,5,3,NULL,0,"
        "'11111111-1111-1111-1111-111111111111','33333333-3333-3333-3333-333333333333',NULL,'UTC'),"
        "(1002,'disabled-user','none',NULL,1,1,0,0,0,0,0,4,NULL,0,"
        "'11111111-1111-1111-1111-111111111111','44444444-4444-4444-4444-444444444444',NULL,'UTC');\n"
    ).encode("utf-8")


def _sql_eostore() -> bytes:
    payload = json.dumps({
        "name": "ext-ops",
        "uuid": "33333333-3333-3333-3333-333333333333",
        "cli_priv": 2,
        "EXTERNAL_UPDATED": 1,
        "external_roles": {"55555555-5555-5555-5555-555555555555": 1},
        "domains": {"66666666-6666-6666-6666-666666666666": 1},
        "permissions": {"66666666-6666-6666-6666-666666666666": 1},
        "auth_data": CANARY_EO_AUTH,
    }).replace("'", "\\'")
    return (
        "CREATE TABLE `EOStore` (\n"
        "  `uuid` varchar(36),\n"
        "  `type` varchar(64),\n"
        "  `data` longblob\n"
        ");\n"
        f"INSERT INTO `EOStore` VALUES ('33333333-3333-3333-3333-333333333333','User','{payload}');\n"
    ).encode("utf-8")


def _sql_auth_ldap() -> bytes:
    return (
        "CREATE TABLE `auth_ldap_users` (\n"
        "  `auth_uuid` varchar(36),\n"
        "  `users` text\n"
        ");\n"
        "INSERT INTO `auth_ldap_users` VALUES ('77777777-7777-7777-7777-777777777777','ext-ops,other-admin');\n"
    ).encode("utf-8")


def _sql_last_login() -> bytes:
    return (
        "CREATE TABLE `user_last_login` (\n"
        "  `user_id` int(10),\n"
        "  `last_login_time` int(10),\n"
        "  `remote_host_ip` varchar(255)\n"
        ");\n"
        "INSERT INTO `user_last_login` VALUES (1,1700000000,'192.0.2.10'),(1001,1700000100,'198.51.100.20');\n"
    ).encode("utf-8")


def _sql_realms() -> bytes:
    return (
        "CREATE TABLE `realm_info` (\n"
        "  `realm_id` int(10),\n"
        "  `name` varchar(255),\n"
        "  `type` varchar(255),\n"
        "  `deleted_time` int(10),\n"
        "  `timeout_user_sessions_seconds` int(10),\n"
        "  `active_auth_timeout_user_sessions_seconds` int(10),\n"
        "  `last_mod` timestamp\n"
        ");\n"
        "INSERT INTO `realm_info` VALUES "
        "(1,'Discovered Identities','Discovered',0,0,0,'2024-01-01 00:00:00'),"
        "(6,'CORP_AD','AD',0,86400,86400,'2024-01-02 00:00:00'),"
        "(3,'OLD_LDAP','LDAP',1660000000,86400,86400,'2022-08-01 00:00:00');\n"
    ).encode("utf-8")


def _sql_identities() -> bytes:
    return (
        "CREATE TABLE `user_identities` (\n"
        "  `realm_id` int(10),\n"
        "  `id` int(10),\n"
        "  `username` varchar(255),\n"
        "  `first_name` text,\n"
        "  `last_name` text,\n"
        "  `email` varchar(50),\n"
        "  `dept` text,\n"
        "  `sync_status` varchar(32),\n"
        "  `for_policy` tinyint(3),\n"
        "  `has_login` tinyint(4),\n"
        "  `deleted` tinyint(3),\n"
        "  `last_seen` int(10),\n"
        "  `last_updated` int(10)\n"
        ");\n"
        "INSERT INTO `user_identities` VALUES "
        "(6,10,'alice.example','Alice','Example','alice@example.test','Security','synchronized',1,1,0,1700000000,1700000200),"
        "(1,11,'bob.discovered',NULL,NULL,NULL,NULL,'local',0,0,0,0,1700000300);\n"
    ).encode("utf-8")


def _sql_sso_empty() -> bytes:
    return (
        "CREATE TABLE `sso` (\n"
        "  `token` varchar(255),\n"
        "  `expiration_date` int(10)\n"
        ");\n"
    ).encode("utf-8")


def test_parse_identity_dumps_redacts_secrets_and_merges_metadata():
    inventory = parse_identity_dumps({
        "users": _sql_users(),
        "EOStore": _sql_eostore(),
        "auth_ldap_users": _sql_auth_ldap(),
        "user_last_login": _sql_last_login(),
        "realm_info": _sql_realms(),
        "user_identities": _sql_identities(),
        "sso": _sql_sso_empty(),
    })

    serialized = json.dumps(inventory)
    assert CANARY_HASH not in serialized
    assert CANARY_EO_AUTH not in serialized
    assert CANARY_SSO_TOKEN not in serialized

    assert inventory["source_plane"] == "fmc_management_sql"
    assert len(inventory["fmc_users"]) == 3
    by_name = {u["username"]: u for u in inventory["fmc_users"]}

    assert by_name["admin"]["password_configured"] is True
    assert by_name["admin"]["last_login_remote_ip"] == "192.0.2.10"
    assert by_name["ext-ops"]["cli_priv"] == 2
    assert by_name["ext-ops"]["password_configured"] is True
    assert by_name["ext-ops"]["external_role_uuids"] == ["55555555-5555-5555-5555-555555555555"]
    assert by_name["ext-ops"]["ldap_auth_source_uuids"] == ["77777777-7777-7777-7777-777777777777"]
    assert by_name["disabled-user"]["active_raw"] == 1
    assert by_name["disabled-user"]["password_configured"] is False

    realms = {r["name"]: r for r in inventory["realms"]}
    assert realms["CORP_AD"]["deleted"] is False
    assert realms["OLD_LDAP"]["deleted"] is True
    assert realms["OLD_LDAP"]["deleted_time"] is not None

    assert len(inventory["user_identities"]) == 2
    assert inventory["empty_or_optional_tables"]["sso"] == 0
    assert inventory["empty_or_optional_tables"]["EOGroup"] is None
