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
    assert authz.extraction_status == "SOURCE_ONLY"
    assert authz.review_reasons == []

    assert len(result.config.aaa_accounting_rules) == 1
    acct = result.config.aaa_accounting_rules[0]
    assert acct.server_group == "New-ISE-TACACS"
    assert acct.source_attributes["privilege_level"] == 15

    # Local user password-date merged onto existing user without conflict
    users = [item for item in result.config.local_users if item.username == "bnmdcadm"]
    assert len(users) == 1
    assert users[0].source_attributes["password_date"] == "Feb 9 2021"
    assert users[0].extraction_status == "SOURCE_ONLY"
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

