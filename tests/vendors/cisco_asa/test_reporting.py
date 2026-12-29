from __future__ import annotations

"""Unit tests for Cisco ASA Phase 2: address semantics, where-used, incoming refs & VPN inspector."""


from fwmigrate.source_reporting.object_relationships import (
    cisco_asa_address_references,
    cisco_asa_group_references,
)
from fwmigrate.analysis.objects.semantics import AddressKind, DefinitionStatus
from fwmigrate.vendors.cisco_asa.address_semantics import (
    classify_address,
    classify_inline_endpoint,
    classify_name_alias,
)
from fwmigrate.vendors.cisco_asa.model.address import CiscoNameAlias, CiscoNetworkObject
from fwmigrate.vendors.cisco_asa.source_report import CiscoASASourceReporter
from fwmigrate.vendors.cisco_asa.vpn_inspector import build_cisco_asa_vpn_inspector
from fwmigrate.vendors.cisco_asa.where_used import search_cisco_asa_where_used


SAMPLE_ASA_CONFIG = """\
hostname ASA-PHASE2
names
name 198.51.100.10 PEER_ALIAS
!
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 203.0.113.1 255.255.255.0
!
interface GigabitEthernet0/1
 nameif inside
 security-level 100
 ip address 10.10.0.1 255.255.255.0
!
object network HOST_WEB
 host 10.10.0.50
object network NET_LAN
 subnet 10.10.0.0 255.255.255.0
object network RNG_POOL
 range 10.10.0.100 10.10.0.120
object network FQDN_API
 fqdn api.example.com
object-group network GRP_SERVERS
 network-object object HOST_WEB
 network-object 10.20.0.0 255.255.255.0
object-group network GRP_OUTER
 group-object GRP_SERVERS
!
object service SVC_HTTPS
 service tcp destination eq https
!
access-list INSIDE_IN extended permit tcp object-group GRP_OUTER any eq https
access-list CRYPTO_ACL extended permit ip object NET_LAN 172.16.0.0 255.255.0.0
!
nat (inside,outside) source static HOST_WEB 203.0.113.50
!
route outside 172.16.0.0 255.255.0.0 PEER_ALIAS 1
!
crypto ipsec ikev1 transform-set TSET_LEGACY esp-3des esp-md5-hmac
crypto ikev1 policy 10
 authentication pre-share
 encryption aes
 hash sha
 group 2
 lifetime 86400
crypto map CMAP 10 match address CRYPTO_ACL
crypto map CMAP 10 set peer PEER_ALIAS
crypto map CMAP 10 set ikev1 transform-set TSET_LEGACY
crypto map CMAP 10 set pfs group2
crypto map CMAP interface outside
!
tunnel-group PEER_ALIAS type ipsec-l2l
tunnel-group PEER_ALIAS ipsec-attributes
 ikev1 pre-shared-key *****
"""


def test_address_semantics_classifications() -> None:
    host = classify_address(CiscoNetworkObject(name="h1", type="host", value="10.0.0.5"))
    assert host.address_kind == AddressKind.IP_HOST
    assert host.normalized_value == "10.0.0.5/32"
    assert host.definition_status == DefinitionStatus.VALID

    subnet = classify_address(CiscoNetworkObject(name="s1", type="subnet", value="10.0.0.0/24"))
    assert subnet.address_kind == AddressKind.IP_SUBNET
    assert subnet.normalized_value == "10.0.0.0/24"

    rng = classify_address(CiscoNetworkObject(name="r1", type="range", value="10.0.0.1-10.0.0.10"))
    assert rng.address_kind == AddressKind.IP_RANGE
    assert rng.normalized_value == "10.0.0.1-10.0.0.10"

    fqdn = classify_address(CiscoNetworkObject(name="f1", type="fqdn", value="*.example.com"))
    assert fqdn.address_kind == AddressKind.WILDCARD_FQDN

    alias = classify_name_alias(CiscoNameAlias(name="PEER_ALIAS", ip_address="198.51.100.10"))
    assert alias.address_kind == AddressKind.IP_HOST
    assert alias.normalized_value == "198.51.100.10/32"

    inline = classify_inline_endpoint("any4")
    assert inline.address_kind == AddressKind.SPECIAL
    assert inline.normalized_value == "any4"


def test_incoming_references_and_web_report_projection() -> None:
    reporter = CiscoASASourceReporter()
    analysis = reporter.analyze_source(SAMPLE_ASA_CONFIG)
    preview = reporter.build_preview(analysis)

    addrs = {row["name"]: row for row in preview["sections"]["addresses"]}
    assert addrs["HOST_WEB"]["address_kind"] == "ip_host"
    assert addrs["HOST_WEB"]["normalized_value"] == "10.10.0.50/32"
    assert addrs["HOST_WEB"]["object_id"]
    assert any(ref["reference_type"] == "group_membership" for ref in addrs["HOST_WEB"]["incoming_references"])
    assert any(ref["reference_type"] == "nat_reference" for ref in addrs["HOST_WEB"]["incoming_references"])

    groups = {row["name"]: row for row in preview["sections"]["address_groups"]}
    assert any(ref["reference_type"] == "group_membership" for ref in groups["GRP_SERVERS"]["incoming_references"])
    assert any(ref["reference_type"] == "policy_source" for ref in groups["GRP_OUTER"]["incoming_references"])

    group_edges = cisco_asa_group_references(analysis.config, analysis.derived.references)
    assert (None, "GRP_SERVERS") in group_edges
    all_refs = cisco_asa_address_references(analysis.config, analysis.derived.references)
    assert all_refs


def test_where_used_search_resolves_ip_groups_nat_routes_and_vpn() -> None:
    reporter = CiscoASASourceReporter()
    analysis = reporter.analyze_source(SAMPLE_ASA_CONFIG)

    res_ip = search_cisco_asa_where_used(analysis.config, "10.10.0.50")
    assert res_ip["vendor"] == "cisco_asa"
    assert res_ip["query_type"] == "ip"
    assert "HOST_WEB" in res_ip["resolved_objects"]
    assert "GRP_SERVERS" in res_ip["resolved_objects"]
    assert "GRP_OUTER" in res_ip["resolved_objects"]
    cats = {c["key"]: c for c in res_ip["categories"]}
    assert cats["addresses_and_groups"]["count"] >= 3
    assert cats["nat_vip_pools"]["count"] >= 1
    assert cats["policies"]["count"] >= 1

    res_alias = search_cisco_asa_where_used(analysis.config, "198.51.100.10")
    assert "PEER_ALIAS" in res_alias["resolved_objects"]
    alias_cats = {c["key"]: c for c in res_alias["categories"]}
    assert alias_cats["static_routes"]["count"] >= 1
    assert alias_cats["vpn_and_interfaces"]["count"] >= 2


def test_vpn_inspector_builds_4_layer_rows_and_weak_crypto_findings() -> None:
    reporter = CiscoASASourceReporter()
    analysis = reporter.analyze_source(SAMPLE_ASA_CONFIG)
    preview = reporter.build_preview(analysis)

    inspector = preview["sections"]["vpn_inspector"]
    assert len(inspector) == 1
    row = inspector[0]
    assert row["name"] == "CMAP #10"
    assert row["vpn_mode"] == "policy-based"
    assert row["ike_version"] == "1"
    assert row["tunnel_interface"] == "outside"
    assert row["phase2_count"] == 1
    assert row["policy_count"] == 1
    codes = {f["code"] for f in row["findings"]}
    assert "LEGACY_IKEV1" in codes
    assert "WEAK_CRYPTO" in codes
    assert row["health"] == "warning"

    direct = build_cisco_asa_vpn_inspector(analysis.config, analysis.derived)
    assert direct == inspector

from fwmigrate.vendors.cisco_asa.source_report import extract_cisco_asa_source


def test_ipsec_profile_lifetimes_preview_and_full_excel_projection():
    from io import BytesIO

    from openpyxl import load_workbook

    from fwmigrate.vendors.cisco_asa.source_report import CiscoASASourceReporter

    config_text = """\
crypto ipsec profile NUMERIC
 set security-association lifetime seconds 3600
 set security-association lifetime kilobytes 1048576
crypto ipsec profile UNLIMITED
 set security-association lifetime kilobytes UNLIMITED
crypto ipsec profile OMITTED
crypto ipsec profile SECONDS_UNLIMITED
 set security-association lifetime seconds unlimited
crypto ipsec profile PARTIAL
 set unsupported-example value
hostname ASA-LIFETIME-TEST
"""
    reporter = CiscoASASourceReporter()
    result = reporter.analyze_source(config_text)
    profiles = {item.name: item for item in result.config.ipsec_profiles}

    assert profiles["NUMERIC"].sa_lifetime_seconds == 3600
    assert profiles["NUMERIC"].sa_lifetime_kilobytes == 1048576
    assert {"sa_lifetime_seconds", "sa_lifetime_kilobytes"}.issubset(profiles["NUMERIC"].explicit_fields)
    assert profiles["UNLIMITED"].sa_lifetime_kilobytes == "unlimited"
    assert "sa_lifetime_kilobytes" in profiles["UNLIMITED"].explicit_fields
    assert profiles["OMITTED"].sa_lifetime_seconds is None
    assert profiles["OMITTED"].sa_lifetime_kilobytes is None
    assert profiles["OMITTED"].explicit_fields.isdisjoint({"sa_lifetime_seconds", "sa_lifetime_kilobytes"})
    assert profiles["SECONDS_UNLIMITED"].sa_lifetime_seconds is None
    assert profiles["SECONDS_UNLIMITED"].extraction_status == "PARTIAL"
    assert profiles["SECONDS_UNLIMITED"].review_reasons == ["Unsupported IPsec profile child syntax"]
    assert profiles["PARTIAL"].extraction_status == "PARTIAL"
    assert profiles["PARTIAL"].requires_manual_review is True
    assert profiles["PARTIAL"].review_reasons == ["Unsupported IPsec profile child syntax"]
    assert profiles["PARTIAL"].raw_extra["unmodeled_lines"] == ["set unsupported-example value"]
    assert result.config.hostname == "ASA-LIFETIME-TEST"

    preview = reporter.build_preview(result)
    assert preview["source"]["vpn"]["ipsec_profiles"][1]["sa_lifetime_kilobytes"] == "unlimited"
    assert preview["sections"]["ipsec_profiles"][1]["sa_lifetime_kilobytes"] == "unlimited"

    output = BytesIO()
    reporter.export_excel(result, output, profile="full")
    output.seek(0)
    worksheet = load_workbook(output, data_only=True)["IPsec Profiles"]
    header_row = next(row for row in range(1, worksheet.max_row + 1)
                      if worksheet.cell(row, 1).value == "Name")
    headers = [cell.value for cell in worksheet[header_row]]
    lifetime_column = headers.index("Sa Lifetime Kilobytes") + 1
    rows = {worksheet.cell(row, 1).value: worksheet.cell(row, lifetime_column).value
            for row in range(header_row + 1, worksheet.max_row + 1)}
    assert rows["NUMERIC"] == 1048576
    assert isinstance(rows["NUMERIC"], int)
    assert rows["UNLIMITED"] == "unlimited"
    assert rows["OMITTED"] is None


def test_reopened_object_network_nat_aaa_console_global_ssh_telnet_and_multi_timeouts():
    config_text = """
! ASA Version 9.7(1)
!
interface GigabitEthernet1/1
 nameif outside
 security-level 0
 ip address dhcp setroute
!
interface GigabitEthernet1/2
 nameif inside_1
 security-level 100
 ip address 192.168.1.1 255.255.255.0
!
object network obj_any1
 subnet 0.0.0.0 0.0.0.0
!
object network obj_any1
 nat (inside_1,outside) dynamic interface
!
timeout xlate 3:00:00
timeout conn 1:00:00 half-closed 0:10:00 udp 0:02:00 sctp 0:02:00 icmp 0:00:02
timeout sunrpc 0:10:00 h323 0:05:00 h225 1:00:00 mgcp 0:05:00 mgcp-pat 0:05:00
timeout sip 0:30:00 sip_media 0:02:00 sip-invite 0:03:00 sip-disconnect 0:02:00
timeout sip-provisional-media 0:02:00 uauth 0:05:00 absolute
timeout igp stale-route 0:01:10
!
aaa authentication ssh console LOCAL
aaa authentication http console LOCAL
aaa authorization http console LOCAL
!
telnet 192.168.1.0 255.255.255.0 inside_1
telnet timeout 5
ssh scopy enable
ssh stricthostkeycheck
ssh 192.168.1.0 255.255.255.0 inside_1
ssh timeout 5
ssh key-exchange group dh-group14-sha1
"""
    result = extract_cisco_asa_source(config_text)

    # 1. Re-opened object network NAT should merge onto obj_any1 without duplicate or PARSE_ERROR
    obj_any1_list = [obj for obj in result.config.network_objects if obj.name == "obj_any1"]
    assert len(obj_any1_list) == 1
    assert obj_any1_list[0].extraction_status == "EXTRACTED"
    assert obj_any1_list[0].nat_lines == ["nat (inside_1,outside) dynamic interface"]
    assert len(result.config.nat_rules) == 1
    assert result.config.nat_rules[0].owning_object == "obj_any1"

    # 2. Validation errors and unresolved references should be zero
    assert result.validation.errors == ()
    assert result.derived.relationship_issues == ()

    # 3. Global ssh/telnet settings should not create PARSE_ERROR management access rules
    assert all(rule.extraction_status != "PARSE_ERROR" for rule in result.config.management_access_rules)
    assert len(result.config.management_access_rules) == 2

    # 4. Multi-pair timeout lines should parse without PARSE_ERROR
    timeouts = [item for item in result.config.connection_controls if item.control_type == "timeout"]
    assert len(timeouts) == 6
    assert all(item.extraction_status != "PARSE_ERROR" for item in timeouts)
    conn_timeout = next(item for item in timeouts if item.timeout_tcp == "1:00:00")
    assert conn_timeout.timeout_half_closed == "0:10:00"
    assert conn_timeout.timeout_udp == "0:02:00"
    assert conn_timeout.timeout_icmp == "0:00:02"
    assert conn_timeout.source_attributes["extra_timeouts"]["sctp"] == "0:02:00"


def test_trustpoint_unmodeled_subcommands_preserved_in_raw_extra():
    from fwmigrate.vendors.cisco_asa.source_report import CiscoASASourceReporter

    config_text = """
ASA Version 9.18(4)22
hostname DCRSA03
crypto ca trustpoint TrustPoint-ISE-DC-New2
 enrollment terminal
 ocsp url http://dcise1.example.local:2560/ocsp
 match certificate DCRAS override ocsp trustpoint TrustPoint-ISE-DC-Node-New2 15 url http://dcise1.example.local:2560/ocsp/
 crl configure
"""
    reporter = CiscoASASourceReporter()
    result = reporter.analyze_source(config_text)
    preview = reporter.build_preview(result)

    assert preview["vendor"] == "cisco_asa"
    assert preview["hostname"] == "DCRSA03"
    tp = next(item for item in result.config.trustpoint_records if item.name == "TrustPoint-ISE-DC-New2")
    assert tp.raw_extra["unmodeled_lines"] == [
        "match certificate DCRAS override ocsp trustpoint TrustPoint-ISE-DC-Node-New2 15 url http://dcise1.example.local:2560/ocsp/"
    ]


def test_aaa_keywords_username_password_date_metadata_and_no_duplicate_unsupported():
    from io import BytesIO
    from openpyxl import load_workbook
    from fwmigrate.vendors.cisco_asa.source_report import CiscoASASourceReporter

    config_text = """
: Saved
:
: Serial Number: JAD22150EV6
: Hardware:   FPR-2120, 14848 MB RAM, CPU MIPS 1200 MHz
!
ASA Version 9.16(4)71
!
hostname DCRAS1
!
interface GigabitEthernet0/0
 nameif inside
 security-level 100
 ip address 10.1.1.1 255.255.255.0
!
ip local pool VPN_POOL 10.200.1.1-10.200.1.50 mask 255.255.255.0
!
aaa-server New-ISE-TACACS protocol tacacs+
aaa-server New-ISE-TACACS (inside) host 10.1.1.10
 key *****
!
aaa authentication ssh console New-ISE-TACACS LOCAL
aaa authorization exec authentication-server auto-enable
aaa accounting command privilege 15 New-ISE-TACACS
!
username bnmdcadm password ***** pbkdf2 privilege 15
username bnmdcadm password-date Feb 9 2021
!
group-policy GP_VPN internal
group-policy GP_VPN attributes
 address-pools value VPN_POOL
!
tunnel-group TG_VPN type remote-access
tunnel-group TG_VPN general-attributes
 address-pool VPN_POOL
 default-group-policy GP_VPN
"""
    reporter = CiscoASASourceReporter()
    result = reporter.analyze_source(config_text)

    # 1. Zero validation errors and unresolved references
    assert result.validation.errors == ()
    assert result.derived.relationship_issues == ()

    # Authorization with authentication-server & accounting with privilege 15
    assert len(result.config.aaa_authorization_rules) == 1
    authz = result.config.aaa_authorization_rules[0]
    assert authz.server_group is None
    assert "authentication-server" in authz.options
    assert authz.extraction_status == "PARTIAL"
    assert authz.authentication_server and authz.auto_enable
    assert authz.review_reasons == []

    assert len(result.config.aaa_accounting_rules) == 1
    acct = result.config.aaa_accounting_rules[0]
    assert acct.server_group == "New-ISE-TACACS"
    assert acct.source_attributes["privilege_level"] == 15

    # Local user password-date merged onto existing user without conflict
    users = [item for item in result.config.local_users if item.username == "bnmdcadm"]
    assert len(users) == 1
    assert users[0].source_attributes["password_date"] == "Feb 9 2021"
    assert users[0].extraction_status == "EXTRACTED"
    assert users[0].review_reasons == []

    # 2. Serial Number & Version extracted across config, preview, and Excel Summary
    assert result.config.serial_number == "JAD22150EV6"
    assert result.config.version == "9.16(4)71"

    preview = reporter.build_preview(result)
    assert preview["serial_number"] == "JAD22150EV6"
    assert preview["source_version"] == "9.16(4)71"
    assert preview["summary"]["serial_number"] == "JAD22150EV6"
    assert preview["summary"]["source_version"] == "9.16(4)71"

    buf = BytesIO()
    reporter.export_excel(result, buf, source_name="DCRAS1.txt")
    buf.seek(0)
    wb = load_workbook(buf, data_only=True)
    summary_rows = {row[1]: row[2] for row in wb["Summary"].iter_rows(values_only=True) if len(row) >= 3 and row[1] is not None}
    assert summary_rows["Serial Number"] == "JAD22150EV6"
    assert summary_rows["Version"] == "9.16(4)71"

    # 3. No duplicate "No Cisco ASA extraction handler" warnings for handled source-only blocks
    no_handler = [item for item in result.config.unsupported_commands if item.get("reason") == "No Cisco ASA extraction handler"]
    assert no_handler == []


def test_acl_object_destination_and_service_group_are_disambiguated():
    config_text = """\
object network WEB01
 host 10.0.0.10
object-group service WEB_PORTS tcp
 port-object eq www
 port-object eq https
access-list outside_access extended permit tcp any4 object WEB01 object-group WEB_PORTS
access-group outside_access global
"""
    result = extract_cisco_asa_source(config_text)
    rule = result.config.access_rules[0]
    assert rule.destination_endpoint.type == "object"
    assert rule.destination_endpoint.value == "WEB01"
    assert rule.source_port is None
    assert rule.destination_port.operator == "object-group"
    assert rule.destination_port.object_name == "WEB_PORTS"
    assert not [issue for issue in result.derived.relationship_issues if issue.status.value != "RESOLVED"]


def test_transform_set_mode_and_username_attributes_merge_without_duplicate_references():
    config_text = """\
crypto ipsec ikev1 transform-set TS1 esp-aes esp-sha-hmac
crypto ipsec ikev1 transform-set TS1 mode transport
username remote-user password example encrypted
username remote-user attributes
 service-type remote-access
"""
    result = extract_cisco_asa_source(config_text)
    assert len(result.config.ipsec_transform_sets) == 1
    transform = result.config.ipsec_transform_sets[0]
    assert (transform.encryption, transform.authentication, transform.mode) == ("esp-aes", "esp-sha-hmac", "transport")
    users = [item for item in result.config.local_users if item.username == "remote-user"]
    assert len(users) == 1
    assert users[0].service_type == "remote-access"
    assert users[0].password_present
    assert "example" not in " ".join(users[0].raw_lines)
    assert not [issue for issue in result.derived.relationship_issues if issue.status.value == "AMBIGUOUS"]


def test_null0_route_and_bgp_process_are_typed_and_reported():
    from io import BytesIO

    from openpyxl import load_workbook

    from fwmigrate.vendors.cisco_asa.source_report import CiscoASASourceReporter

    config_text = """\
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 192.0.2.1 255.255.255.0
route Null0 10.0.0.0 255.0.0.0 200
router bgp 65002
 bgp log-neighbor-changes
 bgp graceful-restart
 address-family ipv4 unicast
  neighbor 192.0.2.2 remote-as 65003
  neighbor 192.0.2.2 activate
  network 10.0.0.0 mask 255.0.0.0
  maximum-paths 2
  no auto-summary
  no synchronization
 exit-address-family
"""
    reporter = CiscoASASourceReporter()
    result = reporter.analyze_source(config_text)
    assert not [issue for issue in result.derived.relationship_issues if issue.reference_name == "Null0"]
    process = result.config.bgp_processes[0]
    assert process.autonomous_system == 65002
    routing_coverage = next(item for item in result.source_sections if item.path == "dynamic-routing")
    assert routing_coverage.status.value == "PARTIAL"
    family = process.address_families[0]
    assert family.name == "ipv4 unicast"
    assert family.neighbors[0].remote_as == 65003
    assert family.neighbors[0].active is True
    assert family.networks[0].mask == "255.0.0.0"
    assert (family.maximum_paths, family.auto_summary, family.synchronization) == (2, False, False)
    preview = reporter.build_preview(result)
    assert preview["source"]["routing"]["bgp"][0]["autonomous_system"] == 65002
    output = BytesIO()
    reporter.export_excel(result, output)
    output.seek(0)
    workbook = load_workbook(output, read_only=True, data_only=True)
    bgp_rows = list(workbook["BGP"].iter_rows(values_only=True))
    assert len(bgp_rows) == 4
    assert bgp_rows[3][2] == 65002


def test_crypto_global_wccp_dap_and_partial_device_settings_are_reported_safely():
    from io import BytesIO

    from openpyxl import load_workbook

    from fwmigrate.vendors.cisco_asa.source_report import CiscoASASourceReporter

    config_text = """\
crypto ikev1 enable outside
crypto ikev2 enable outside
crypto ikev2 remote-access trustpoint VPN-TP
crypto isakmp identity address
crypto ipsec security-association pmtu-aging 10
wccp web-cache redirect-list WCCP-ACL group-list WCCP-GROUP password ********
wccp interface inside web-cache redirect in
dynamic-access-policy-record DfltAccessPolicy
ftp mode passive
no pager lines 24
arp timeout 14400
"""
    reporter = CiscoASASourceReporter()
    result = reporter.analyze_source(config_text)

    assert {item.setting_type for item in result.config.crypto_settings} == {
        "ike-enable", "remote-access-trustpoint", "isakmp-identity", "ipsec-pmtu-aging",
    }
    wccp = result.config.wccp_settings[0]
    assert (wccp.service_id, wccp.redirect_acl, wccp.group_acl) == ("web-cache", "WCCP-ACL", "WCCP-GROUP")
    assert wccp.password_present is True
    assert wccp.interface == "inside" and wccp.direction == "in"
    assert len(result.config.dynamic_access_policies) == 1

    settings = {item.setting: item for item in result.config.management_settings
                if item.name.startswith("source-setting:")}
    assert settings["ftp mode"].values == ["passive"]
    assert settings["pager lines"].negated is True
    assert settings["pager lines"].values == ["24"]
    assert all(item.extraction_status == "PARTIAL" and item.requires_manual_review
               for item in settings.values())

    output = BytesIO()
    reporter.export_excel(result, output, profile="full")
    output.seek(0)
    workbook = load_workbook(output, data_only=True)
    assert workbook["Crypto Settings"].max_row >= 2
    assert workbook["WCCP"].max_row >= 2
    assert workbook["Dynamic Access Policies"].max_row >= 2
    device_settings = workbook["Device Settings"]
    header_row = next(row for row in range(1, device_settings.max_row + 1)
                      if device_settings.cell(row, 1).value == "Name")
    device_headers = [cell.value for cell in device_settings[header_row]]
    assert "Values" in device_headers
    assert "Negated" in device_headers
    assert not any("********" in str(cell.value)
                   for sheet in workbook.worksheets for row in sheet.iter_rows() for cell in row)


def test_compact_acl_preview_preserves_port_operators():
    from fwmigrate.vendors.cisco_asa.source_report import CiscoASASourceReporter
    reporter = CiscoASASourceReporter()
    analysis = reporter.analyze_source("access-list outside extended permit tcp any range 1024 65535 any eq 443\n")
    row = reporter.build_preview(analysis)["sections"]["policies"][0]
    assert "range 1024 65535" in row["source_port"]
    assert "eq 443" in row["destination_port"]
    assert "Source port" in row["match_conditions"]
