from io import BytesIO

from openpyxl import load_workbook

from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter


def check_exports(analysis, expected):
    for profile in ("fast", "full"):
        output = BytesIO()
        FortiGateSourceReporter().export_excel(analysis, output, profile=profile)
        workbook = load_workbook(output, read_only=True, data_only=True)
        for sheet, column, value in expected:
            worksheet = workbook[sheet]
            headers = next(worksheet.iter_rows(min_row=3, max_row=3, values_only=True))
            assert column in headers, (sheet, headers)
            index = headers.index(column)
            # Streaming XLSX rows may omit trailing empty cells. Read the
            # requested column explicitly rather than indexing ragged rows.
            rows = worksheet.iter_rows(min_row=4, min_col=index + 1, max_col=index + 1, values_only=True)
            assert any(row and value in str(row[0]) for row in rows), (
                profile,
                sheet,
                column,
            )
        workbook.close()


def test_policy_ipsec_and_sdwan_review():
    reporter = FortiGateSourceReporter()
    result = reporter.analyze_source("""config firewall policy
 edit 7
  set match-vip enable
  set traffic-shaper upstream
  set ztna-ems-tag tag1 tag2
  set session-ttl never
 next
end
config vpn ipsec phase1-interface
 edit remote
  set mode-cfg enable
  set authusrgrp employees
  set ipv4-split-include internal
  set ipv4-start-ip 192.0.2.1
  set psksecret test-secret
 next
end
config system sdwan
 config health-check
  edit link
   set update-static-route disable
  next
 end
 config service
  edit 1
   set internet-service enable
   set internet-service-name example
   set internet-service-app-ctrl 100 200
  next
 end
end
""")
    config = result.extracted.config
    assert config.firewall.firewall_policies[0].raw_extra["match-vip"] == "enable"
    assert config.firewall.firewall_policies[0].ztna_ems_tag == ["tag1", "tag2"]
    assert config.vpn.ipsec_phase1[0].raw_extra["mode-cfg"] == "enable"
    assert config.network.sdwan_settings[0].services[0].internet_service_app_ctrl == [100, 200]
    assert {"traffic_shaper", "authusrgrp", "ipv4_split_include"} <= {
        i.field for i in result.validation.issues
    }
    preview = reporter.build_preview(result)["sections"]
    assert "test-secret" not in str(preview)
    assert "Migration review" in preview["policies"][0]["review"]
    assert "Migration review" in preview["vpn_tunnels"][0]["review"]
    assert preview["policies"][0]["match_vip"] == "enable"
    assert preview["vpn_tunnels"][0]["authusrgrp"] == "employees"
    assert preview["sdwan"][0]["health_checks"][0]["update_static_route"] == "disable"
    check_exports(
        result,
        [
            ("Policies", "Match VIP", "enable"),
            ("VPN Phase 1", "Authentication Group", "employees"),
            ("SD-WAN Rules", "Internet Service Names", "example"),
        ],
    )


def test_access_and_session_scope():
    reporter = FortiGateSourceReporter()
    result = reporter.analyze_source("""config vdom
 edit red
  config authentication scheme
   edit local
    set method basic
    set user-database staff
   next
  end
  config authentication rule
   edit users
    set srcintf lan
    set active-auth-method local
   next
  end
  config system session-ttl
   config port
    edit 1
     set protocol 6
     set timeout 7200
    next
    edit 2
     set timeout invalid
    next
   end
  end
  config vpn ssl settings
   set reqclientcert enable
   set login-block-time 120
   set banned-cipher RSA SHA1
  end
  config system dhcp server
   edit 1
    set vci-string phone tablet
    set ntp-service local
   next
  end
 next
 edit blue
  config authentication rule
   edit users
    set active-auth-method local
   next
  end
 next
end
""")
    sections = reporter.build_preview(result)["sections"]
    assert [
        row["scheme_resolution"]["active_auth_method"]
        for row in sections["fortigate_auth_rules"]
    ] == ["Resolved", "Missing"]
    assert sections["ssl_vpn_settings"][0]["banned_cipher"] == ["RSA", "SHA1"]
    assert (
        result.extracted.config.vpn.ssl_vpn_settings[0].raw_extra["reqclientcert"]
        == "enable"
    )
    assert sections["dhcp_servers"][0]["vci_string"] == ["phone", "tablet"]
    assert sections["session_ttl_ports"][0]["timeout"] == 7200
    assert sections["session_ttl_ports"][1]["timeout"] is None
    assert any(
        issue.domain == "source_value" and issue.vdom == "red" and issue.field == "timeout"
        for issue in result.validation.issues
    )
    assert [
        i.vdom for i in result.validation.issues if i.field == "active_auth_method"
    ] == ["blue"]
    check_exports(
        result,
        [
            ("Authentication Rules", "Active Scheme", "local"),
            ("Session TTL Ports", "Timeout", "7200"),
            ("SSL VPN Settings", "Login Block Time", "120"),
        ],
    )


def test_profile_accounting_and_dlp_references():
    reporter = FortiGateSourceReporter()
    result = reporter.analyze_source("""config dnsfilter profile
 edit dns
  config domain-filter
   set domain-filter-table 4
   set unknown-key retained
  end
  config ftgd-dns
   set options error-allow
  end
 next
end
config webfilter profile
 edit web
  config override
   set ovrd-scope user
  end
 next
end
config antivirus profile
 edit av
  set external-blocklist-enable-all enable
 next
end
config dlp profile
 edit inspection
  config rule
   edit 1
    set filter-by sensor
    set proto smtp http
    set data-type absent
    set severity high
   next
  end
 next
end
config firewall policy
 edit 1
  set dlp-profile inspection
 next
end
""")
    sections = reporter.build_preview(result)["sections"]
    coverage = {
        row["source_path"]: row["status"] for row in sections["extraction_coverage"]
    }
    assert coverage["dnsfilter profile domain-filter"] == "TYPED_WITH_RAW_EXTRA"
    assert (
        coverage["dnsfilter profile ftgd-dns"]
        == coverage["webfilter profile override"]
        == "TYPED"
    )
    assert (
        sections["dnsfilter_profiles"][0]["domain_filter"]["additional_settings"][
            "unknown_key"
        ]
        == "retained"
    )
    assert sections["dlp_profiles"][0]["children"][0]["protocol"] == ["smtp", "http"]
    assert sections["policies"][0]["dlp_profile"] == "inspection"
    assert any(issue.field == "data_type" for issue in result.validation.issues)
    check_exports(
        result,
        [
            ("DLP Rules", "Severity", "high"),
            ("DNS Filter Profiles", "FortiGuard Options", "error-allow"),
            ("Web Filter Profiles", "Override Settings", "user"),
            ("Antivirus Profiles", "All External Blocklists", "enable"),
        ],
    )


def test_scoped_references_and_hygiene():
    from fwmigrate.vendors.fortigate.security_audit import analyze_fortigate_hygiene

    reporter = FortiGateSourceReporter()
    result = reporter.analyze_source("""config system global
 set auth-ike-saml-port 1001
end
config system settings
 set default-voip-alg-mode kernel-helper-based
end
config firewall address
 edit peer
  set type interface-subnet
  set interface missing
 next
 edit exception
  set type geography
  set country MY
 next
end
config firewall addrgrp
 edit group
  set exclude enable
  set exclude-member exception
 next
end
config vpn ipsec phase1-interface
 edit mobile
  set ipv4-split-include peer
 next
end
config system sdwan
 config members
  edit 1
   set interface wan
  next
 end
 config health-check
  edit probe
   set members 0
  next
 end
 config service
  edit 2
   set priority-members 1 42
   set health-check probe
  next
 end
end
""")
    broken = {
        (issue.source_field, issue.reference)
        for issue in result.derived.broken_references
    }
    assert ("interface", "missing") in broken
    assert ("priority_members", "42") in broken
    assert ("priority_members", "1") not in broken
    assert ("members", "0") not in broken
    assert ("health_check", "probe") not in broken
    config = result.extracted.config
    assert config.objects.addresses[0].associated_interface is None
    assert config.objects.addresses[0].interface == "missing"
    assert not {"peer", "exception"} & {
        row["name"] for row in analyze_fortigate_hygiene(
            config, references=result.derived.references,
            relationship_context=result.derived.relationship_context,
        )["unused_objects"]
    }
    check_exports(
        result,
        [
            ("System Global", "IKE SAML Port", "1001"),
            ("Addresses", "Country", "MY"),
            ("VDOM Operating Settings", "VoIP ALG Mode", "kernel-helper-based"),
        ],
    )


def test_waf_signature_class_and_unknown_setting():
    reporter = FortiGateSourceReporter()
    result = reporter.analyze_source("""config waf profile
 edit inspect
  config signature
   config main-class 20000000
    set action block
    set log enable
    set future-setting retained
   end
  end
 next
end
""")
    sections = reporter.build_preview(result)["sections"]
    child = sections["waf_profiles"][0]["children"][0]
    assert child["values"]["action"] == "block"
    assert child["additional_settings"]["future_setting"] == "retained"
    assert any(
        row["source_path"].endswith("main-class 20000000")
        and row["status"] == "TYPED_WITH_RAW_EXTRA"
        for row in sections["extraction_coverage"]
    )
    check_exports(result, [("WAF Profiles", "Child Settings", "20000000")])


def test_email_alerts_and_custom_replacement_messages_cross_surface():
    reporter = FortiGateSourceReporter()
    result = reporter.analyze_source("""config alertemail setting
 set mailto1 "admin@example.test"
 set filter-mode category
 set email-interval 2
 set IPS-logs enable
 set HA-logs disable
end
config system email-server
 set server "smtp.example.test"
 set port 587
 set security starttls
 set authenticate enable
 set password ENC synthetic-email-secret
end
config system replacemsg alertmail "alertmail-virus"
end
config system replacemsg alertmail "alertmail-block"
 set buffer "Custom notification"
 set format text
end
""")
    sections = reporter.build_preview(result)["sections"]
    alerts = {row["source_path"]: row for row in sections["email_alerts"]}
    assert alerts["alertemail setting"]["mailto1"] == "admin@example.test"
    assert alerts["alertemail setting"]["email_interval"] == 2
    assert alerts["alertemail setting"]["ips_logs"] == "enable"
    assert alerts["system email-server"]["server"] == "smtp.example.test"
    assert alerts["system email-server"]["password_configured"] is True
    assert "synthetic-email-secret" not in str(sections)
    assert len(sections["replacement_messages"]) == 1
    assert sections["replacement_messages"][0]["name"] == "alertmail-block"
    assert sections["replacement_messages"][0]["extraction_status"] == "SOURCE_ONLY"
    check_exports(result, [
        ("Email Alerts", "Value", "admin@example.test"),
        ("Email Alerts", "Value", "smtp.example.test"),
        ("Replacement Messages", "Name", "alertmail-block"),
        ("Replacement Messages", "Extraction Status", "Source Only"),
    ])


def test_empty_email_and_message_defaults_do_not_create_report_sections():
    reporter = FortiGateSourceReporter()
    result = reporter.analyze_source("""config alertemail setting
end
config system email-server
end
config system replacemsg alertmail "alertmail-virus"
end
""")
    sections = reporter.build_preview(result)["sections"]
    assert not sections["email_alerts"]
    assert not sections["replacement_messages"]


def test_sdwan_topology_and_reference_workbook_parity():
    reporter = FortiGateSourceReporter()
    analysis = reporter.analyze_source("""config system interface
 edit wan1
  set type physical
 next
end
config system sdwan
 config zone
  edit internet
  next
 end
 config members
  edit 1
   set interface wan1
   set zone internet
  next
 end
 config service
  edit 7
   set name internet-rule
   set mode manual
   set priority-members 1
  next
 end
end
config firewall policy
 edit 1
  set name outbound
  set dstintf internet
 next
end
""")
    topology = reporter.build_preview(analysis)["sections"]["sdwan"][0]["topology_rows"]
    zone = next(row for row in topology if row["kind"] == "Zone")
    member = next(row for row in topology if row["relationship"] == "Member")
    assert member["parent_id"] == zone["id"]
    check_exports(analysis, [
        ("SD-WAN Topology", "Node", member["name"]),
        ("SD-WAN Topology", "Parent ID", zone["id"]),
        ("SD-WAN References", "Referenced Configuration", "outbound"),
        ("SD-WAN Rules", "Steering Strategy", "Manual"),
    ])
