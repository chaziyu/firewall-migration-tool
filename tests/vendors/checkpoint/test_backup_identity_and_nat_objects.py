"""Synthetic tests for enhanced Check Point native backup extraction."""

from __future__ import annotations

import io
import json

from fwmigrate.collection.checkpoint.backup_sql import read_management_bundle
from fwmigrate.vendors.checkpoint.source_report import CheckPointSourceReporter

DOM = "41e821a0-3720-11e3-aa6e-0800200c9fde"
USER_UID = "11111111-1111-4111-8111-111111111101"
AD_USER_UID = "11111111-1111-4111-8111-111111111102"
AD_GROUP_UID = "11111111-1111-4111-8111-111111111103"
ADMIN_PROF_UID = "11111111-1111-4111-8111-111111111104"
DYN_UID = "11111111-1111-4111-8111-111111111105"
HOST_DOM_UID = "11111111-1111-4111-8111-111111111106"
TIME_UID = "11111111-1111-4111-8111-111111111107"
SCHED_UID = "11111111-1111-4111-8111-111111111108"
GTP_UID = "11111111-1111-4111-8111-111111111109"
CITRIX_UID = "11111111-1111-4111-8111-111111111110"
SUBSVC_UID = "11111111-1111-4111-8111-111111111111"
VPN_UID = "11111111-1111-4111-8111-111111111112"
NAT_SHARED_SEC_UID = "22222222-2222-4222-8222-222222222201"
NAT_RULE_UID = "22222222-2222-4222-8222-222222222202"
ELI_UID = "22222222-2222-4222-8222-222222222203"
TAG_UID = "33333333-3333-4333-8333-333333333301"
FOLDER_UID = "33333333-3333-4333-8333-333333333302"
WS_UID = "33333333-3333-4333-8333-333333333303"
INST_UID = "33333333-3333-4333-8333-333333333304"
INST_RESP_UID = "33333333-3333-4333-8333-333333333305"
GW_UID = "33333333-3333-4333-8333-333333333306"
RULE_UID = "44444444-4444-4444-8444-444444444401"


def _synthetic_dump() -> bytes:
    lines = [
        "COPY domainversion (domainid, currentversion) FROM stdin;",
        f"{DOM}\t5",
        "\\.",
        "COPY domainbase_data (objid, name, domaintype, domainid, dlesession, fromversion, toversion, deleted) FROM stdin;",
        f"{DOM}\tLocal\tLOCAL_DOMAIN\t{DOM}\t0\t0\t10\tf",
        "\\.",
        "COPY accessctrlrule_data (objid, name, domainid, dlesession, fromversion, toversion, deleted) FROM stdin;",
        f"{RULE_UID}\tSampleRule\t{DOM}\t0\t0\t10\tf",
        "\\.",
        "COPY natsharedsection_data (objid, name, domainid, dlesession, fromversion, toversion, deleted) FROM stdin;",
        f"{NAT_SHARED_SEC_UID}\tSharedNatSec\t{DOM}\t0\t0\t10\tf",
        "\\.",
        "COPY rulebaseentitylocalinstance_data (objid, entity, entitytype, owner, parenteli, parententity, position_, enabled, effectivelyenabled, domainid, dlesession, fromversion, toversion, deleted) FROM stdin;",
        f"{ELI_UID}\t{NAT_RULE_UID}\tRULE\t{NAT_SHARED_SEC_UID}\t\\N\t{NAT_SHARED_SEC_UID}\t001\tt\tt\t{DOM}\t0\t0\t10\tf",
        "\\.",
        "COPY domainworksession (objid, domainid, dlesession, publishnumber, alignedtopublishnumber, publishtime, sessionversion, state, inwork, worksessionid) FROM stdin;",
        f"{WS_UID}\t{DOM}\t0\t42\t0\t2026-10-01 12:00:00\t5\tPUBLISHED\tf\t{WS_UID}",
        "\\.",
        "COPY installstatus (objid, domainid, cluster, target, installdate, worksession) FROM stdin;",
        f"{INST_UID}\t{DOM}\tf\t{GW_UID}\t2026-10-01 13:00:00\t{WS_UID}",
        "\\.",
        "COPY installpolicyresponse (objid, domainid, cluster, gatewayid, policyid, statuscode, fastinstallstatus, worksession) FROM stdin;",
        f"{INST_RESP_UID}\t{DOM}\tf\t{GW_UID}\t{WS_UID}\t0\t\\N\t{WS_UID}",
        "\\.",
        "COPY tag_data (objid, name, domainid, dlesession, fromversion, toversion, deleted) FROM stdin;",
        f"{TAG_UID}\tprod\t{DOM}\t0\t0\t10\tf",
        "\\.",
        "COPY folder_data (objid, name, fullpath, domainid, dlesession, fromversion, toversion, deleted) FROM stdin;",
        f"{FOLDER_UID}\tNetwork\t/Network\t{DOM}\t0\t0\t10\tf",
        "\\.",
        "COPY dleobjectderef_data (objid, checkpointobjid, name, cpmitype, cpmitable, fwset, domainid, dlesession, fromversion, toversion, deleted) FROM stdin;",
        f"{AD_USER_UID}\t{AD_USER_UID}\tjdoe\tad_user\tad_users\t( :display_name (\"Jane Doe\") :sam_account_name (jdoe) :email (\"jdoe@example.invalid\") :department (SecOps) :company (Acme) :password (\"super-secret-value\") )\t{DOM}\t0\t0\t10\tf",
        f"{AD_GROUP_UID}\t{AD_GROUP_UID}\tNetAdmins\tad_group\tad_groups\t( :display_name (\"Net Admins\") :group_name (NetAdmins) :dn (\"CN=NetAdmins,DC=example,DC=invalid\") )\t{DOM}\t0\t0\t10\tf",
        f"{USER_UID}\t{USER_UID}\tlocal_alice\tuser\tusers\t( :password (\"another-secret\") )\t{DOM}\t0\t0\t10\tf",
        f"{ADMIN_PROF_UID}\t{ADMIN_PROF_UID}\tReadOnlyProfile\tadministrator_profile\tcp_administrators\t( )\t{DOM}\t0\t0\t10\tf",
        f"{DYN_UID}\t{DYN_UID}\tLocalDyn\tdynamic_net_obj\tnetwork_objects\t( :name (LocalDyn) )\t{DOM}\t0\t0\t10\tf",
        f"{HOST_DOM_UID}\t{HOST_DOM_UID}\tCorpHost\thostname\tnetwork_objects\t( :host (corp.example.invalid) )\t{DOM}\t0\t0\t10\tf",
        f"{TIME_UID}\t{TIME_UID}\tWorkHours\ttime\ttimes\t( :time1_active (true) :from_hour1 (9) :from_minute1 (0) :to_hour1 (17) :to_minute1 (30) :time2_active (false) :from_hour2 (0) :from_minute2 (0) :to_hour2 (0) :to_minute2 (0) )\t{DOM}\t0\t0\t10\tf",
        f"{SCHED_UID}\t{SCHED_UID}\tMidnight\tscheduled_event\ttimes\t( :time1_active (true) :from_hour1 (0) :from_minute1 (0) :to_hour1 (1) :to_minute1 (0) )\t{DOM}\t0\t0\t10\tf",
        f"{GTP_UID}\t{GTP_UID}\tgtp_test\tgtp_v2\tservices\t( :port (2123) )\t{DOM}\t0\t0\t10\tf",
        f"{CITRIX_UID}\t{CITRIX_UID}\tcitrix_test\ttcp_citrix\tservices\t( :port (1494) )\t{DOM}\t0\t0\t10\tf",
        f"{SUBSVC_UID}\t{SUBSVC_UID}\tsub_test\ttcp_subservice\tservices\t( :port (8080) )\t{DOM}\t0\t0\t10\tf",
        f"{VPN_UID}\t{VPN_UID}\tCorpVPN\tintranet_community\tcommunities\t( :topology (meshed) :disable_NAT (true) :enable_MEP (false) :support_wire_mode (true) :participant_gateways ( :ReferenceObject ( :Uid (\"{{{GW_UID}}}\") :Name (GW1) :Table (network_objects) ) ) :cryptography ( :cryptography_type_support (ike_v1_only) :cryptography_profile (custom_profile) ) )\t{DOM}\t0\t0\t10\tf",
        "\\.",
    ]
    return ("\n".join(lines) + "\n").encode("utf-8")


def test_enhanced_objects_secret_redaction_and_evidence():
    summary, responses = read_management_bundle(io.BytesIO(_synthetic_dump()))

    # No generic show-objects leftover for newly dispatched types.
    by_cmd = {r["command"]: r["data"].get("objects", []) for r in responses}
    assert "show-objects" not in by_cmd

    # AD users, AD groups, local users, and admin profiles extracted cleanly.
    users = by_cmd["show-users"]
    assert len(users) == 2
    ad_user = next(u for u in users if u["name"] == "jdoe")
    assert ad_user["backup-identity-source"] == "active-directory"
    assert ad_user["display-name"] == "Jane Doe"
    assert ad_user["department"] == "SecOps"
    assert "super-secret-value" not in json.dumps(users)
    assert "another-secret" not in json.dumps(users)

    user_groups = by_cmd["show-user-groups"]
    assert len(user_groups) == 1
    assert user_groups[0]["backup-identity-source"] == "active-directory"
    assert user_groups[0]["display-name"] == "Net Admins"
    assert user_groups[0]["backup-membership-status"] == "Directory membership unverified"
    assert "members" not in user_groups[0]
    assert "users" not in user_groups[0]

    from fwmigrate.vendors.checkpoint.web_report import build_checkpoint_preview
    bundle = json.dumps({"format": "checkpoint-export-v1", "responses": responses})
    analysis = CheckPointSourceReporter().analyze_source(bundle)
    rows = build_checkpoint_preview(analysis)["sections"]["user_groups"]
    assert rows[0]["membership_status"] == "Directory membership unverified"
    assert rows[0]["distinguished_name"] == "CN=NetAdmins,DC=example,DC=invalid"

    perm_profiles = by_cmd["show-permission-profiles"]
    assert len(perm_profiles) == 1
    assert perm_profiles[0]["name"] == "ReadOnlyProfile"

    # Typed dispatch for dynamic_net_obj, hostname, scheduled_event, gtp_v2, tcp_citrix, tcp_subservice.
    assert [o["name"] for o in by_cmd["show-dynamic-objects"]] == ["LocalDyn"]
    assert by_cmd["show-dns-domains"][0]["domain-name"] == "corp.example.invalid"
    assert len(by_cmd["show-services-gtp"]) == 1
    assert len(by_cmd["show-services-citrix-tcp"]) == 1
    assert len(by_cmd["show-services-tcp"]) == 1

    # Daily active hour/minute windows extracted on time & scheduled_event objects.
    times = {t["name"]: t for t in by_cmd["show-times"]}
    assert times["WorkHours"]["hours-ranges"] == [{"index": 1, "from": "09:00", "to": "17:30", "enabled": True}]
    assert times["Midnight"]["hours-ranges"] == [{"index": 1, "from": "00:00", "to": "01:00", "enabled": True}]
    assert times["Midnight"]["backup-source-class"] == "scheduled_event"

    # VPN flags, participant_gateways fallback, and encryption-method extracted.
    vpn = by_cmd["show-vpn-communities"][0]
    assert vpn["community-type"] == "meshed"
    assert vpn["backup-disable-nat"] is True
    assert vpn["backup-enable-mep"] is False
    assert vpn["backup-support-wire-mode"] is True
    assert vpn["participating-gateways"][0]["uid"] == GW_UID
    assert vpn["encryption-method"] == "ike_v1_only"
    assert vpn["backup-cryptography-profile"] == "custom_profile"

    # Publish/install/tag/folder evidence emitted cleanly without PII.
    ev_types = {row["type"] for row in summary}
    assert "backup-domain-publish-evidence" in ev_types
    assert "backup-install-status-evidence" in ev_types
    assert "backup-tag-inventory-evidence" in ev_types
    assert "backup-folder-inventory-evidence" in ev_types
    pub = next(r for r in summary if r["type"] == "backup-domain-publish-evidence")
    assert pub["counts"]["latest_publish_number"] == 42
    assert pub["counts"]["published_sessions"] == 1
    inst = next(r for r in summary if r["type"] == "backup-install-status-evidence")
    assert inst["counts"]["installstatus_rows"] == 1
    assert inst["counts"]["installpolicyresponse_rows"] == 1

    # Full reporter pipeline succeeds end-to-end.
    bundle = {"format": "checkpoint-export-v1", "responses": responses}
    result = CheckPointSourceReporter().analyze_source(json.dumps(bundle))
    assert len(result.config.users) == 2
    assert len(result.config.user_groups) == 1
    assert len(result.config.permission_profiles) == 1
    assert len(result.config.times) == 2
    assert len(result.config.dynamic_addresses) == 1
    assert len(result.config.dns_domains) == 1


def test_ldap_auth_usercheck_tracks_ssl_ips_and_auto_nat():
    gw_uid = "55555555-5555-4555-8555-555555555501"
    lines = [
        "COPY domainversion (domainid, currentversion) FROM stdin;",
        f"{DOM}\t5",
        "\\.",
        "COPY domainbase_data (objid, name, domaintype, domainid, dlesession, fromversion, toversion, deleted) FROM stdin;",
        f"{DOM}\tLocal\tLOCAL_DOMAIN\t{DOM}\t0\t0\t10\tf",
        "\\.",
        "COPY accessctrlrule_data (objid, name, domainid, dlesession, fromversion, toversion, deleted) FROM stdin;",
        f"{RULE_UID}\tSampleRule\t{DOM}\t0\t0\t10\tf",
        "\\.",
        "COPY dleobjectderef_data (objid, checkpointobjid, name, cpmitype, cpmitable, fwset, domainid, dlesession, fromversion, toversion, deleted) FROM stdin;",
        # Item 1: LDAP, auth realm, UserCheck (with fake secrets that MUST never leak).
        f"55555555-5555-4555-8555-555555555502\t55555555-5555-4555-8555-555555555502\tCorpLDAP\tldap_policy\tldap\t( :Common ( :server (ldap.example.invalid) ) :Read ( :bind_password (\"never-leak-ldap\") ) )\t{DOM}\t0\t0\t10\tf",
        f"55555555-5555-4555-8555-555555555503\t55555555-5555-4555-8555-555555555503\tCorpRealm\trealm_authentication_object\tauthentication_objects\t( :display_string (\"Corp MFA\") :disabled (false) :display_in_client (true) :require_password_in_first_challenge (true) )\t{DOM}\t0\t0\t10\tf",
        f"55555555-5555-4555-8555-555555555504\t55555555-5555-4555-8555-555555555504\tBlockPage\tuser_check_interaction_scheme\tuser_check_interactions\t( :display_name (\"Blocked\") :blade_name (AppFW) :action_type (Block) :fallback_action (Block) :default_language (en) )\t{DOM}\t0\t0\t10\tf",
        # Item 2: Tracking profiles.
        f"55555555-5555-4555-8555-555555555505\t55555555-5555-4555-8555-555555555505\tLogTrack\trulebase_basic_track\trulebase_tracks\t( :display_name (\"Log\") :tracking_type (LOG) :sort_order (1) )\t{DOM}\t0\t0\t10\tf",
        f"55555555-5555-4555-8555-555555555506\t55555555-5555-4555-8555-555555555506\tAlertTrack\talert\ttracks\t( :alert (mail) :format (full) )\t{DOM}\t0\t0\t10\tf",
        # Item 3: SSL inspection settings, blacklisted cert, CA group, cert ref, trusted CA catalog, IPS signature catalog.
        f"55555555-5555-4555-8555-555555555507\t55555555-5555-4555-8555-555555555507\tSSLGlobal\t\tssl_inspection\t( :ssl_min_ver (TLSv1.2) :ssl_max_ver (TLSv1.3) :drop_from_expired_cert (true) :ssl_cert_key (\"never-leak-ssl-key\") )\t{DOM}\t0\t0\t10\tf",
        f"55555555-5555-4555-8555-555555555508\t55555555-5555-4555-8555-555555555508\tBadCert\tcert_black_listed\tssl_inspection\t( :ca_dn (\"CN=BadCA\") :serial_number (\"AABB\") )\t{DOM}\t0\t0\t10\tf",
        f"55555555-5555-4555-8555-555555555509\t55555555-5555-4555-8555-555555555509\tCAGroup\tgroup_of_trusted_ca_certs\tssl_inspection\t( :group_display_name (\"Trusted\") :trusted_ca_member ( :a (1) ) )\t{DOM}\t0\t0\t10\tf",
        f"55555555-5555-4555-8555-555555555510\t55555555-5555-4555-8555-555555555510\tOutboundCert\thttps_cert_ref_holder\tssl_inspection\t( :display_name (\"Outbound CA\") :cert_key (\"never-leak-cert-key\") )\t{DOM}\t0\t0\t10\tf",
        f"55555555-5555-4555-8555-555555555511\t55555555-5555-4555-8555-555555555511\tBuiltinCA\ttrusted_ca_cert\tssl_inspection\t( :added_by (CheckPoint) :status (trusted) :buffer (\"raw-cert-buffer-omit\") )\t{DOM}\t0\t0\t10\tf",
        f"55555555-5555-4555-8555-555555555512\t55555555-5555-4555-8555-555555555512\tSig1\tips_signature\tips_signatures\t( :inspect_handler (http_handler) )\t{DOM}\t0\t0\t10\tf",
        # Item 4: Automatic object NAT (static, hide, and mismatched flag evidence).
        f"{gw_uid}\t{gw_uid}\tGW1\tgateway_ckp\tnetwork_objects\t( :ipaddr (198.51.100.1) :IPSec_cluster_nat (true) :cluster_anti_spoofing (true) :support_ike_v2 (false) )\t{DOM}\t0\t0\t10\tf",
        f"55555555-5555-4555-8555-555555555520\t55555555-5555-4555-8555-555555555520\tStaticNatHost\thost\tnetwork_objects\t( :ipaddr (10.1.1.10) :add_adtr_rule (true) :NAT ( :netobj_adtr_method (static) :valid_ipaddr (203.0.113.10) :generate_nat_rules (true) :the_firewalling_obj ( :ReferenceObject ( :Uid (\"{{{gw_uid}}}\") :Name (GW1) :Table (network_objects) ) ) ) )\t{DOM}\t0\t0\t10\tf",
        f"55555555-5555-4555-8555-555555555521\t55555555-5555-4555-8555-555555555521\tHideNatNet\tnetwork\tnetwork_objects\t( :ipaddr (10.2.0.0) :netmask (255.255.0.0) :add_adtr_rule (true) :NAT ( :netobj_adtr_method (hide) :valid_ipaddr (203.0.113.20) :generate_nat_rules (true) ) )\t{DOM}\t0\t0\t10\tf",
        f"55555555-5555-4555-8555-555555555522\t55555555-5555-4555-8555-555555555522\tMismatchNatHost\thost\tnetwork_objects\t( :ipaddr (10.1.1.99) :add_adtr_rule (false) :NAT ( :netobj_adtr_method (hide) :generate_nat_rules (true) ) )\t{DOM}\t0\t0\t10\tf",
        "\\.",
    ]
    summary, responses = read_management_bundle(io.BytesIO(("\n".join(lines) + "\n").encode("utf-8")))
    summary_json = json.dumps(summary)
    assert "never-leak-ldap" not in summary_json
    assert "never-leak-ssl-key" not in summary_json
    assert "never-leak-cert-key" not in summary_json
    assert "raw-cert-buffer-omit" not in summary_json

    by_type = {}
    for row in summary:
        by_type.setdefault(row["type"], []).append(row)

    assert by_type["backup-auth-ldap-evidence"][0]["source_fields"]["has_common_branch"] is True
    assert by_type["backup-auth-ldap-evidence"][0]["source_fields"]["has_read_branch"] is True
    assert by_type["backup-auth-realm-evidence"][0]["source_fields"]["display_string"] == "Corp MFA"
    assert by_type["backup-usercheck-evidence"][0]["source_fields"]["blade_name"] == "AppFW"
    assert len(by_type["backup-tracking-profile-evidence"]) == 2
    assert by_type["backup-ssl-inspection-settings-evidence"][0]["source_fields"]["ssl_min_ver"] == "TLSv1.2"
    assert by_type["backup-ssl-blacklisted-cert-evidence"][0]["source_fields"]["serial_number"] == "AABB"
    assert by_type["backup-ssl-ca-group-evidence"][0]["source_fields"]["group_display_name"] == "Trusted"
    assert by_type["backup-ssl-cert-ref-evidence"][0]["source_fields"]["cert_key_configured"] is True
    assert by_type["backup-ssl-trusted-ca-summary"][0]["counts"]["total"] == 1
    assert by_type["backup-ips-catalog-summary"][0]["counts"]["total"] == 1
    assert by_type["backup-ips-catalog-summary"][0]["counts"]["by_inspect_handler"] == {"http_handler": 1}

    by_cmd = {r["command"]: r["data"].get("objects", []) for r in responses}
    gw = by_cmd["show-gateways-and-servers"][0]
    assert gw["backup-blade-flags"] == {
        "ipsec-cluster-nat": True,
        "cluster-anti-spoofing": True,
        "support-ike-v2": False,
    }
    static_host = next(h for h in by_cmd["show-hosts"] if h["name"] == "StaticNatHost")
    assert static_host["nat-settings"]["method"] == "static"
    assert static_host["nat-settings"]["ipv4-address"] == "203.0.113.10"
    assert static_host["backup-nat-targets"][0]["name"] == "GW1"

    hide_net = next(n for n in by_cmd["show-networks"] if n["name"] == "HideNatNet")
    assert hide_net["nat-settings"]["method"] == "hide"
    assert hide_net["nat-settings"]["ipv4-address"] == "203.0.113.20"

    mismatch_host = next(h for h in by_cmd["show-hosts"] if h["name"] == "MismatchNatHost")
    assert mismatch_host["backup-object-nat-enabled"] is False
    assert mismatch_host["backup-generate-nat-rules"] is True
    assert mismatch_host["backup-nat-flag-evidence"] == "stored-flags-differ-semantics-unverified"
    assert "nat-settings" not in mismatch_host
