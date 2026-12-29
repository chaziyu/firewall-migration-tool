from __future__ import annotations

import json

from fwmigrate.vendors.cisco_ftd.fmc.backup.identity_sql import apply_identity_inventory
from fwmigrate.vendors.cisco_ftd.derived import build_ftd_derived_views
from fwmigrate.vendors.cisco_ftd.fmc.backup.inspection import project_inspection
from fwmigrate.vendors.cisco_ftd.fmc.backup.lina_identity import add_lina_identity
from fwmigrate.vendors.cisco_ftd.model import CiscoFTDConfig, CiscoFTDGroupPolicy
from fwmigrate.vendors.cisco_ftd.web_report.coverage import TYPED_SECTIONS
from fwmigrate.vendors.cisco_ftd.web_report.shared import _typed_rows

CANARY_LDAP_PW = "CANARY_LDAP_BIND_SECRET_111"
CANARY_AD_PW = "CANARY_AD_JOIN_SECRET_222"
CANARY_CLI_USER_PW = "CANARY_CLI_USER_HASH_333"
CANARY_CLI_AAA_PW = "CANARY_CLI_AAA_PASS_444"


def test_identity_realm_maps_groups_and_redacts_passwords():
    config = CiscoFTDConfig(source_plane="fmc-backup")
    base = {
        "source_id": "11111111-2222-3333-4444-555555555555",
        "name": "CORP_AD",
        "domain_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        "source_plane": "fmc-backup",
        "source_attributes": {},
    }
    data = {
        "type": "AD",
        "enabled": "1",
        "baseDN": "dc=example,dc=test",
        "groupDN": "ou=groups,dc=example,dc=test",
        "groupAttribute": "member",
        "adPrimaryDomain": "example.test",
        "ldapUsername": "svc-reader@example.test",
        "ldapPassword": CANARY_LDAP_PW,
        "adJoinPassword": CANARY_AD_PW,
        "included_groups": ["NetAdmins", "SecOps", "NetAdmins"],
        "excluded_groups": [],
        "included_users": [],
        "excluded_users": [],
        "directory_configurations": [
            {
                "hostname": "dc01.example.test",
                "port": "636",
                "enabled": "1",
                "ldapPassword": CANARY_LDAP_PW,
                "adJoinPassword": CANARY_AD_PW,
            }
        ],
    }

    assert project_inspection(config, "IdentityRealm", base, data) is True
    assert len(config.realms) == 1
    realm = config.realms[0]
    assert realm.base_dn == "dc=example,dc=test"
    assert realm.group_dn == "ou=groups,dc=example,dc=test"
    assert realm.ad_primary_domain == "example.test"
    assert realm.included_groups == ["NetAdmins", "SecOps", "NetAdmins"]
    assert realm.source_attributes["ldap_password_configured"] is True
    assert realm.source_attributes["ad_join_password_configured"] is True
    assert realm.directory_configurations == [
        {
            "hostname": "dc01.example.test",
            "port": 636,
            "enabled": True,
            "ldap_password_configured": True,
            "ad_join_password_configured": True,
        }
    ]
    assert [g.name for g in config.realm_user_groups] == ["NetAdmins", "SecOps"]
    assert config.realm_user_groups[0].realm.name == "CORP_AD"

    serialized = config.model_dump_json()
    assert CANARY_LDAP_PW not in serialized
    assert CANARY_AD_PW not in serialized


def test_apply_identity_inventory_keeps_manager_realms_separate():
    config = CiscoFTDConfig(source_plane="fmc-backup")
    project_inspection(
        config,
        "IdentityRealm",
        {
            "source_id": "11111111-2222-3333-4444-555555555555",
            "name": "CORP_AD",
            "domain_id": "dom-1",
            "source_plane": "fmc-backup",
            "source_attributes": {},
        },
        {
            "type": "AD",
            "enabled": "1",
            "realmID": "6",
            "included_groups": ["SecOps"],
        },
    )
    apply_identity_inventory(config, {
        "source_plane": "fmc_management_sql",
        "fmc_users": [
            {
                "id": 1,
                "uuid": "22222222-2222-2222-2222-222222222222",
                "username": "admin",
                "active_raw": 0,
                "deleted": False,
                "auth_type_id": 4,
                "cli_priv": 2,
                "password_configured": True,
                "external_role_uuids": ["33333333-3333-3333-3333-333333333333"],
                "ldap_auth_source_uuids": [],
                "domain_uuids": [],
                "permission_domain_uuids": [],
            }
        ],
        "realms": [
            {"realm_id": 6, "name": "CORP_AD", "type": "AD", "deleted": False, "timeout_user_sessions_seconds": 86400},
            {"realm_id": 3, "name": "OLD_LDAP", "type": "LDAP", "deleted": True, "deleted_time": "2022-08-01T00:00:00Z"},
        ],
        "user_identities": [
            {
                "realm_id": 6,
                "id": 10,
                "username": "alice.example",
                "sync_status": "synchronized",
                "for_policy": True,
                "deleted": False,
                "has_login": True,
                "email": "alice@example.test",
                "dept": "Security",
            }
        ],
        "auth_type_mapping": {4: {"name": "FA", "description": "Failed Authentication"}},
        "security_groups": [{"id": 1, "name": "ANY", "tag": 65535, "tag_type": "custom", "deleted": False}],
        "empty_or_optional_tables": {"EOGroup": 0},
        "tables_present": ["users", "realm_info", "user_identities"],
    })

    assert len(config.realms) == 3
    deployed, manager, old = config.realms
    assert deployed.name == manager.name == "CORP_AD"
    assert deployed.enabled is True
    assert deployed.included_groups == ["SecOps"]
    assert "timeout_user_sessions_seconds" not in deployed.source_attributes
    assert manager.source_id == "fmc-sql:realm:6"
    assert manager.source_context == "fmc-management-sql"
    assert manager.source_attributes["timeout_user_sessions_seconds"] == 86400
    assert manager.enabled is None
    candidate, = config.source_metadata["identity_sql_evidence"]["realm_candidates"]
    assert candidate["deployment_source_id"] == deployed.source_id
    assert candidate["match_basis"] == ["NAME", "NATIVE_ID"]
    assert candidate["status"] == "UNVERIFIED_CANDIDATE"
    assert old.name == "OLD_LDAP" and old.enabled is False
    assert len(config.fmc_users) == 1
    assert config.fmc_users[0].enabled is True
    assert config.fmc_users[0].authentication_type == "FA"
    assert config.fmc_users[0].source_attributes["password_configured"] is True
    assert len(config.realm_users) == 1
    assert config.realm_users[0].synchronized is True
    assert config.realm_users[0].realm.source_id == manager.source_id
    assert config.realm_users[0].source_attributes["source_plane"] == "fmc_management_sql"


def test_sql_realm_links_stay_in_sql_scope_and_duplicate_ids_are_ambiguous():
    config = CiscoFTDConfig(source_plane="fmc-backup")
    project_inspection(config, "IdentityRealm", {
        "source_id": "deployment-realm", "name": "Shared", "domain_id": "domain",
        "source_plane": "fmc-backup", "source_attributes": {},
    }, {"type": "AD", "enabled": "1", "realmID": "7"})
    deployed = config.realms[0]
    apply_identity_inventory(config, {
        "realms": [{"realm_id": 7, "name": "Shared", "deleted": True},
                   {"realm_id": 8, "name": "Duplicate A"},
                   {"realm_id": 8, "name": "Duplicate B"}],
        "user_identities": [{"realm_id": 7, "id": 1, "username": "alice"},
                            {"realm_id": 8, "id": 2, "username": "bob"}],
    })
    assert deployed.enabled is True
    assert "sql_deleted" not in deployed.source_attributes
    derived = build_ftd_derived_views(config)
    links = [row for row in derived.resolved_references if row["field"] == "realm"]
    assert [(row["owner"], row["target_id"]) for row in links] == [("alice", "fmc-sql:realm:7")]
    assert any(issue.status == "AMBIGUOUS" for issue in derived.unresolved_references)


def test_add_lina_identity_parses_cli_and_redacts_secrets():
    config = CiscoFTDConfig(source_plane="fmc-backup")
    cli = (
        f"username localops password {CANARY_CLI_USER_PW} encrypted privilege 15\n"
        "aaa-server CORP_LDAP protocol ldap\n"
        "aaa-server CORP_LDAP (inside) host 192.0.2.50\n"
        " server-port 636\n"
        " ldap-base-dn dc=example,dc=test\n"
        " ldap-login-dn cn=bind,dc=example,dc=test\n"
        f" ldap-login-password {CANARY_CLI_AAA_PW}\n"
        "group-policy VPN_GP internal\n"
        "group-policy VPN_GP attributes\n"
        " dns-server value 192.0.2.2 192.0.2.3\n"
        " vpn-tunnel-protocol ssl-client ikev2\n"
        " default-domain value example.test\n"
        " address-pools value VPN_POOL\n"
        " vpn-idle-timeout 30\n"
    )
    summary = add_lina_identity(config, cli)
    assert summary == {"local_users": 1, "aaa_servers": 1, "group_policies": 1}

    assert len(config.local_realm_users) == 1
    user = config.local_realm_users[0]
    assert user.username == "localops"
    assert user.password_configured is True
    assert user.source_attributes["privilege"] == 15

    aaa = [m for m in config.management_settings if m.setting == "aaa-server"]
    assert len(aaa) == 1
    assert aaa[0].source_attributes["secret_configured"] is True
    assert aaa[0].source_attributes["protocol"] == "ldap"
    assert aaa[0].source_attributes["server_port"] == "636"

    assert len(config.group_policies) == 1
    gp = config.group_policies[0]
    assert gp.name == "VPN_GP"
    assert gp.dns_servers == ["192.0.2.2", "192.0.2.3"]
    assert gp.domain_name == "example.test"
    assert gp.protocols == ["ssl-client", "ikev2"]

    serialized = config.model_dump_json()
    assert CANARY_CLI_USER_PW not in serialized
    assert CANARY_CLI_AAA_PW not in serialized

    for section in ("fmc_users", "realm_user_groups", "realm_users", "local_realm_users"):
        assert section in TYPED_SECTIONS
    rows = list(_typed_rows(config, "local_realm_users"))
    assert len(rows) == 1
    assert rows[0]["password_configured"] is True
    assert CANARY_CLI_USER_PW not in json.dumps(rows)


def test_group_policy_projection_uses_scoped_validated_attributes():
    config = CiscoFTDConfig(source_plane="fmc-backup")
    cli = (
        "group-policy STAFF internal\ngroup-policy STAFF attributes\n"
        " split-tunnel-policy tunnelspecified\n ipv6-split-tunnel-policy tunnelall\n"
        " split-tunnel-network-list value NETS\n vpn-filter value FILTER\n"
        " split-dns value example.test branch.example.test\n dns-server none\n"
        " webvpn\n  dns-server value 192.0.2.99\n"
        " !\n dns-server value 192.0.2.77\n"
        "group-policy OTHER attributes\n split-dns none\n"
        " dns-server value secret-marker\n split-tunnel-policy secret-marker\n"
        "interface Ethernet1/1\n dns-server value 192.0.2.88\n"
    )
    add_lina_identity(config, cli, "member")
    staff, other = config.group_policies
    assert staff.source_context == "member"
    assert staff.split_tunnel_policy == "tunnelspecified"
    assert staff.connection_settings == {"is_internal": True, "ipv6_split_tunnel_policy": "tunnelall", "vpn_filter": "FILTER"}
    assert staff.split_tunnel_acl.name == "NETS"
    assert staff.split_dns == ["example.test", "branch.example.test"]
    assert other.split_dns == [] and other.dns_servers is None
    assert "dns-server" in staff.explicit_fields
    assert "secret-marker" not in config.model_dump_json()


def test_group_policy_names_do_not_merge_distinct_source_planes():
    config = CiscoFTDConfig(source_plane="fmc-backup", group_policies=[
        CiscoFTDGroupPolicy(name="STAFF", source_id="vms-1", source_plane="fmc-backup-vms")
    ])
    cli = "group-policy STAFF attributes\n split-tunnel-policy tunnelall\n"
    add_lina_identity(config, cli, "member")
    add_lina_identity(config, cli, "member")
    assert len(config.group_policies) == 2
    assert config.group_policies[0].split_tunnel_policy is None
    assert config.group_policies[1].split_tunnel_policy == "tunnelall"
