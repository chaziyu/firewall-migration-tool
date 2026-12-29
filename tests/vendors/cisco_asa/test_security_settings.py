from fwmigrate.vendors.cisco_asa.parser import CiscoASAParser
from fwmigrate.vendors.cisco_asa.source_report import extract_cisco_asa_source
from io import BytesIO

from openpyxl import load_workbook


def test_security_settings_preserve_scope_values_and_negation():
    result = extract_cisco_asa_source("""\
aaa local authentication attempts max-fail 5
password-policy minimum-length 12
no password-policy minimum-changes
ssl server-version tlsv1.2 dtlsv1.2
ssl cipher tlsv1.2 high
ip verify reverse-path interface outside
no ip verify reverse-path interface inside
""")
    settings = result.config.management_settings
    assert [(s.setting, s.numeric_value) for s in settings[:2]] == [
        ("aaa local authentication attempts max-fail", 5),
        ("password-policy minimum-length", 12),
    ]
    assert settings[2].negated and settings[2].numeric_value is None
    assert settings[3].values == ["tlsv1.2", "dtlsv1.2"]
    assert settings[4].values == ["tlsv1.2", "high"]
    assert (settings[5].enabled, settings[5].values) == (True, ["outside"])
    assert (settings[6].enabled, settings[6].values) == (False, ["inside"])
    assert not result.config.parse_errors
    assert not result.config.unsupported_commands


def test_malformed_security_settings_are_reported():
    config = CiscoASAParser("""\
password-policy minimum-length invalid
aaa local authentication attempts max-fail
ip verify reverse-path interface
ssl server-version
""").parse_raw()
    assert len(config.parse_errors) == 4
    assert all(item.requires_manual_review for item in config.management_settings)


def test_observability_and_access_negations_are_scoped():
    result = extract_cisco_asa_source("""\
logging enable
no logging timestamp
no logging trap
snmp-server enable traps snmp authentication
no snmp-server enable traps snmp authentication
no snmp-server
ssh 192.0.2.0 255.255.255.0 inside
no ssh 192.0.2.0 255.255.255.0 inside
no ssh 2001:db8::/64 outside
""")
    assert [s.setting_type for s in result.config.logging_settings] == ["enable", "timestamp", "trap"]
    assert result.config.logging_settings[1].negated
    assert result.config.snmp_settings[0].trap_types == ["snmp", "authentication"]
    assert result.config.snmp_settings[1].negated
    assert result.config.snmp_settings[2].enabled is False
    assert [r.negated for r in result.config.management_access_rules] == [False, True, True]
    assert result.config.management_access_rules[-1].address_family == "ipv6"
    assert not result.config.parse_errors


def test_dhcp_server_creation_and_explicit_disable():
    parser = CiscoASAParser("""\
dhcpd address 192.0.2.10-192.0.2.20 inside
dhcpd enable inside
no dhcpd enable inside
dhcpd dns 192.0.2.53
""")
    config = parser.parse_raw()
    assert len(config.dhcp_servers) == 1
    assert config.dhcp_servers[0].pool_start == "192.0.2.10"
    assert config.dhcp_servers[0].enabled is False
    assert config.dhcp_global_settings[0].dns_servers == ["192.0.2.53"]
    assert parser._dhcp_server("missing", 1, create=False) is None


def test_legacy_crypto_and_trustpool_are_scoped_and_redacted():
    result = extract_cisco_asa_source("""\
crypto isakmp nat-traversal 30
no crypto isakmp nat-traversal
crypto ipsec df-bit clear-df outside
crypto ca trustpool policy
 auto-import time 03:15:00 url https://user:example-secret@ca.example/bundle?token=example-token
!
""")
    settings = result.config.crypto_settings
    assert settings[0].keepalive_seconds == 30 and settings[0].enabled
    assert settings[1].enabled is False
    assert (settings[2].interface, settings[2].value) == ("outside", "clear-df")
    assert settings[3].auto_import_enabled
    assert settings[3].auto_import_time == "03:15:00"
    assert "example-secret" not in result.config.model_dump_json()
    assert "example-token" not in result.config.model_dump_json()
    assert not result.config.unsupported_commands


def test_telemetry_and_login_password_do_not_store_credentials():
    result = extract_cisco_asa_source("""\
flow-export destination outside 192.0.2.5 2055
passwd example-secret encrypted
no ssh stricthostkeycheck
service resetoutside interface outside
""")
    settings = result.config.management_settings
    assert settings[0].numeric_value == 2055
    assert settings[0].values == ["outside", "192.0.2.5", "2055"]
    assert settings[1].source_attributes["password_present"]
    assert settings[1].password_present and settings[1].encrypted
    assert settings[2].negated and settings[2].enabled is False
    assert settings[3].enabled
    assert "example-secret" not in result.config.model_dump_json()
    assert not result.config.unsupported_commands


def test_snmp_host_options_and_community_redaction():
    result = extract_cisco_asa_source("""\
snmp-server host inside 192.0.2.1 poll community 8 example-secret version 2c udp-port 161
snmp-server host outside 192.0.2.2 version 3 test-user
no snmp-server host inside 192.0.2.1 community 8 another-secret
""")
    first, second, third = result.config.snmp_settings
    assert (first.mode, first.community_present, first.version, first.udp_port) == ("poll", True, "2c", 161)
    assert (second.version, second.username) == ("3", "test-user")
    assert third.negated and third.community_present
    assert "example-secret" not in result.config.model_dump_json()
    assert "another-secret" not in result.config.model_dump_json()


def test_snmp_v3_user_and_aaa_authentication_methods():
    result = extract_cisco_asa_source("""\
snmp-server user monitor group v3 engineID 1234 encrypted auth sha example-auth priv aes 256 example-privacy
aaa authentication ssh console LOCAL
aaa authentication enable console server-group LOCAL
aaa authorization exec authentication-server auto-enable
aaa authorization command LOCAL
""")
    user = result.config.snmp_settings[0]
    assert (user.username, user.group, user.version, user.engine_id) == ("monitor", "group", "3", "1234")
    assert (user.auth_protocol, user.privacy_protocol, user.privacy_key_bits) == ("sha", "aes", 256)
    assert user.auth_password_present and user.privacy_password_present and user.encrypted
    first, second = result.config.aaa_authentication_rules
    assert first.local_method and not first.fallback_local
    assert second.server_group == "server-group" and second.fallback_local and not second.local_method
    exec_rule, command_rule = result.config.aaa_authorization_rules
    assert exec_rule.authentication_server and exec_rule.auto_enable
    assert command_rule.local_method and not command_rule.fallback_local
    assert "example-auth" not in result.config.model_dump_json()
    assert "example-privacy" not in result.config.model_dump_json()
    assert "example-auth" not in repr(result.inventory_items)
    assert "example-privacy" not in repr(result.inventory_items)


def test_ikev2_proposal_fields_are_extracted_and_unknown_children_preserved():
    result = extract_cisco_asa_source("""\
crypto ipsec ikev2 ipsec-proposal EXAMPLE
 protocol esp encryption aes-256 aes
 protocol esp integrity sha-256
 group 14
 unknown-option value
!
""")
    proposal = result.config.ikev2_proposals[0]
    assert proposal.encryption_algorithms == ["aes-256", "aes"]
    assert proposal.integrity_algorithms == ["sha-256"]
    assert proposal.dh_groups == ["14"]
    assert proposal.extraction_status == "PARTIAL"
    assert proposal.requires_manual_review
    assert proposal.raw_extra["unmodeled_lines"] == ["unknown-option value"]


def test_interface_mtu_speed_duplex_and_ike_enable():
    result = extract_cisco_asa_source("""\
interface GigabitEthernet0/1
 mtu 1500
 speed 1000
 duplex full
!
crypto ikev2 enable outside
no crypto ikev2 enable inside
""")
    interface = result.config.interfaces[0]
    assert (interface.mtu, interface.speed, interface.duplex) == (1500, "1000", "full")
    assert [item.enabled for item in result.config.crypto_settings] == [True, False]
    assert not result.config.unsupported_commands


def test_banner_lines_and_removal_preserve_order():
    result = extract_cisco_asa_source("""\
banner motd Authorized access only
banner motd Activity is monitored
no banner login
""")
    settings = result.config.management_settings
    assert [item.values for item in settings] == [["Authorized access only"], ["Activity is monitored"], []]
    assert settings[-1].negated
    assert not result.config.unsupported_commands


def test_call_home_profile_destinations_and_redaction():
    result = extract_cisco_asa_source("""\
no call-home reporting anonymous
call-home
 profile Support
  destination address email support@example.org
  destination address http https://user:example-secret@host.example/submit?token=example-token reference-identity ca
  destination transport-method http
  subscribe-to-alert-group diagnostic
  add-command "copy running-config https://user:embedded-secret@example.org/"
!
""")
    profile = result.config.call_home_profiles[0]
    assert profile.destination_emails == ["support@example.org"]
    assert profile.destination_urls == ["https://[REDACTED]@host.example/submit?[REDACTED]"]
    assert profile.reference_identities == ["ca"]
    assert profile.transport_methods == ["http"]
    assert profile.alert_subscriptions == ["diagnostic"]
    assert "example-secret" not in result.config.model_dump_json()
    assert "example-token" not in result.config.model_dump_json()
    assert "embedded-secret" not in result.config.model_dump_json()
    assert "embedded-secret" not in repr(result.inventory_items)
    from fwmigrate.vendors.cisco_asa.source_report import CiscoASASourceReporter
    reporter = CiscoASASourceReporter()
    preview = reporter.build_preview(result)
    assert preview["sections"]["call_home_profiles"][0]["name"] == "Support"
    output = BytesIO()
    reporter.export_excel(result, output)
    output.seek(0)
    workbook = load_workbook(output, read_only=True)
    assert "Call Home Profiles" in workbook.sheetnames
    workbook.close()


def test_sla_echo_target_and_timers_are_extracted():
    result = extract_cisco_asa_source("""\
sla monitor 10
 type echo protocol ipIcmpEcho 192.0.2.1 interface outside
 frequency 10
 timeout 4000
 threshold 2500
!
""")
    monitor = result.config.sla_monitors[0]
    assert (monitor.operation, monitor.target, monitor.interface) == ("echo", "192.0.2.1", "outside")
    assert (monitor.frequency, monitor.timeout_ms, monitor.threshold_ms) == (10, 4000, 2500)
    assert not monitor.requires_manual_review


def test_version_header_is_accounted_as_extracted():
    result = extract_cisco_asa_source("ASA Version 9.16(4)\n")
    assert result.config.version == "9.16(4)"
    assert result.inventory_items[0].status.value == "EXTRACTED"


def test_pppoe_and_inspection_definitions_are_reported_without_passwords():
    result = extract_cisco_asa_source(r"""\
vpdn group ISP request dialout pppoe
vpdn group ISP ppp authentication pap
vpdn group ISP localname dial-user
vpdn username dial-user password example-secret encrypted
regex blocked_host "example\.org"
""".lstrip("\\\n"))
    group = result.config.vpdn_groups[0]
    assert (group.request_dialout, group.authentication, group.localname) == ("pppoe", ["pap"], "dial-user")
    assert result.config.vpdn_users[0].password_present
    assert result.config.vpdn_users[0].encrypted
    assert result.config.regex_patterns[0].pattern == r"example\.org"
    assert "example-secret" not in result.config.model_dump_json()
    assert not result.config.unsupported_commands
    from fwmigrate.vendors.cisco_asa.source_report import CiscoASASourceReporter
    reporter = CiscoASASourceReporter()
    preview = reporter.build_preview(result)
    assert preview["sections"]["vpdn_groups"][0]["name"] == "ISP"
    assert preview["sections"]["inspection_regex"][0]["pattern"] == r"example\.org"
    output = BytesIO()
    reporter.export_excel(result, output)
    output.seek(0)
    workbook = load_workbook(output, read_only=True)
    assert {"VPDN Groups", "VPDN Users", "Inspection Regex"} <= set(workbook.sheetnames)
    workbook.close()
