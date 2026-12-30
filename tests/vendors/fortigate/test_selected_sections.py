from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter


def _analysis(source):
    return FortiGateSourceReporter().analyze_source(source)


def test_address6_template_preserves_nested_segments():
    config = _analysis('''config firewall address6-template
    edit lan-template
        set ip6 2001:db8::/48
        config subnet-segment
            edit 1
                set bits 16
                set name site
                config values
                    edit main
                        set value 10
                    next
                end
            next
        end
    next
end
''').extracted.config

    assert config.objects.address_templates_ipv6[0].segments[0].values[0].value == "10"


def test_dns_domain_filter_and_ssl_inspection_details_preserve_source_order_and_scope():
    analysis = _analysis('''config vdom
    edit root
        config dnsfilter domain-filter
            edit 12
                set comment root-table
                config entries
                    edit 4
                        set domain "*.example.com"
                        set type wildcard
                        set status enable
                    next
                    edit 2
                        set domain "blocked.example.com"
                        set type simple
                        set action block
                    next
                end
            next
            edit 13
                set comment empty-table
            next
        end
        config dnsfilter profile
            edit profile-root
                config domain-filter
                    set domain-filter-table 12
                end
            next
        end
        config firewall ssl-ssh-profile
            edit inspect
                config https
                    set status deep-inspection
                end
                config ssl-exempt
                    edit 8
                        set type wildcard-fqdn
                        set wildcard-fqdn "*.trusted.example"
                    next
                    edit 3
                        set type fortiguard-category
                        set fortiguard-category 3
                        set status enable
                    next
                    edit 5
                        set type address
                        set address ssl-target
                    next
                    edit 6
                        set type address
                        set address missing-target
                    next
                end
            next
        end
    next
    edit tenant
        config dnsfilter domain-filter
            edit 12
                set comment tenant-table
            next
        end
        config firewall ssl-ssh-profile
            edit inspect
                config https
                end
                config ssl-exempt
                    edit 5
                        set type address
                        set address ssl-target
                    next
                end
            next
        end
    next
end
config firewall address
    edit ssl-target
        set subnet 192.0.2.50 255.255.255.255
    next
end
''')
    config = analysis.extracted.config

    root_tables = [item for item in config.security.dns_domain_filter_tables if item.vdom == "root"]
    tenant_tables = [item for item in config.security.dns_domain_filter_tables if item.vdom == "tenant"]
    assert [item.id for item in root_tables] == [12, 13]
    assert root_tables[0].entries[0].id == 4
    assert root_tables[0].entries[1].id == 2
    assert root_tables[0].entries[0].action is None
    assert root_tables[1].entries == []
    assert tenant_tables[0].id == root_tables[0].id
    profile = config.security.dns_filter_profiles[0]
    assert profile.domain_filter_table == 12
    from fwmigrate.vendors.fortigate.relationships.references.dns import resolve_dns_domain_filter_table
    assert resolve_dns_domain_filter_table(config, vdom="root", table_id=12) == ("Resolved", root_tables[0])
    assert resolve_dns_domain_filter_table(config, vdom="tenant", table_id=12) == ("Resolved", tenant_tables[0])
    root_ssl = next(item for item in config.security.ssl_ssh_profiles if item.vdom == "root")
    tenant_ssl = next(item for item in config.security.ssl_ssh_profiles if item.vdom == "tenant")
    assert root_ssl.protocols[0].protocol == "https"
    assert tenant_ssl.protocols[0].protocol == "https"
    assert tenant_ssl.protocols[0].explicit_fields == set()
    assert [item.id for item in root_ssl.exemptions] == [8, 3, 5, 6]
    assert root_ssl.exemptions[0].wildcard_fqdn == "*.trusted.example"
    assert root_ssl.exemptions[1].fortiguard_category == 3
    profile_detail = next(item for item in FortiGateSourceReporter().build_preview(analysis)["sections"]["ssl_ssh_profiles"] if item["vdom"] == "tenant")
    assert profile_detail["exemptions"][0]["address_resolution"] == ["Missing"]


def test_dlp_and_automation_extraction_keeps_order_and_safe_action_presence():
    config = _analysis('''config dlp profile
    edit inspect
        set summary-proto smtp
        config rule
            edit 20
                set status enable
                set action log-only
                set sensor sensor-a
                set file-size 100
                set proto smtp
            next
            edit 4
                set status disable
            next
        end
    next
end
config dlp sensor
    edit sensor-a
        config entries
            edit 3
                set status enable
                set action log-only
            next
        end
    next
end
config dlp dictionary
    edit dict-a
    next
end
config dlp data-type
    edit type-a
    next
end
config dlp filepattern
    edit pattern-a
        config entries
            edit 9
                set pattern "*.secret"
            next
        end
    next
end
config system automation-trigger
    edit trigger-a
        set trigger-type event-based
        set event-type system-event
        config fields
            edit 2
                set id logid
                set value 101
            next
        end
    next
end
config system automation-action
    edit action-a
        set action-type script
        set status enable
        set delay 5
        set script "do secret"
    next
end
config system automation-stitch
    edit stitch-a
        set status disable
        set trigger trigger-a
        config actions
            edit 8
                set action action-a
                set required enable
                set delay 10
            next
        end
    next
end
''').extracted.config

    assert [item.id for item in config.security.dlp_profiles[0].children] == [20, 4]
    assert config.security.dlp_profiles[0].summary_proto == ["smtp"]
    assert config.security.dlp_profiles[0].children[0].file_size == 100
    assert config.security.dlp_profiles[0].children[0].protocol == ["smtp"]
    assert config.security.dlp_dependencies[0].children[0].id == 3
    assert config.security.dlp_dependencies[-1].children[0].id == 9
    assert config.automation.automation_triggers[0].fields[0]["value"] == "101"
    assert config.automation.automation_actions[0].script_configured is True
    assert "script" not in config.automation.automation_actions[0].values
    assert config.automation.automation_stitches[0].status == "disable"
    assert config.automation.automation_stitches[0].actions[0].id == 8
    assert config.automation.automation_stitches[0].actions[0].order == 0


def test_dlp_missing_targets_are_reported_and_policy_evidence_is_preserved():
    analysis = _analysis('''config firewall policy
    edit 1
        set dlp-profile missing-profile
    next
end
config dlp profile
    edit inspect
        config rule
            edit 9
                set sensor missing-sensor
            next
        end
    next
end
config firewall proxy-policy
    edit 2
        set dlp-profile missing-profile
    next
end
config dlp sensor
    edit scope-test
    next
end
config vdom
    edit tenant
        config dlp profile
            edit tenant-profile
                config rule
                    edit 3
                        set sensor scope-test
                    next
                end
            next
        end
    next
end
''')
    config = analysis.extracted.config
    assert config.firewall.firewall_policies[0].raw_extra.get("dlp-profile") == "missing-profile"
    assert any(item.source_field == "dlp_profile" and item.reference == "missing-profile" for item in analysis.derived.broken_references)
    assert any(item.source_field == "sensor" and item.reference == "missing-sensor" for item in analysis.derived.broken_references)
    assert any(item.source_kind == "dlp_rule" and item.source_vdom == "tenant" and item.reference == "scope-test" for item in analysis.derived.broken_references)
    assert any(item.source_kind == "proxy_policy" and item.reference == "missing-profile" for item in analysis.derived.broken_references)


def test_automation_references_respect_global_and_vdom_scope():
    analysis = _analysis('''config global
    config system automation-trigger
        edit same-trigger
        next
    end
    config system automation-action
        edit same-action
        next
    end
    config system automation-stitch
        edit global-stitch
            set trigger same-trigger
            config actions
                edit 17
                    set action same-action
                next
            end
        next
    end
end
config vdom
    edit tenant
        config system automation-trigger
            edit same-trigger
            next
        end
        config system automation-action
            edit same-action
            next
        end
        config system automation-stitch
            edit tenant-stitch
                set status disable
                set trigger missing-trigger
                config actions
                    edit 17
                        set action same-action
                    next
                end
            next
        end
    next
end
''')
    config = analysis.extracted.config
    assert [(item.name, item.cli_scope) for item in config.automation.automation_triggers] == [("same-trigger", "global"), ("same-trigger", "vdom")]
    assert config.automation.automation_stitches[0].actions[0].id == 17
    assert not any(item.source_kind == "automation_stitch" and item.source_name == "global-stitch" for item in analysis.derived.broken_references)
    assert any(item.source_kind == "automation_stitch" and item.source_name == "tenant-stitch" and item.reference == "missing-trigger" for item in analysis.derived.broken_references)


def test_nac_policy_keeps_source_references():
    analysis = _analysis('''config user nac-policy
    edit known-device
        set firewall-address addr
        set user-group staff
    next
end
config firewall address
    edit addr
        set subnet 192.0.2.1 255.255.255.255
    next
end
config user group
    edit staff
        set group-type firewall
    next
end
''')

    assert analysis.extracted.config.identity.nac_policies[0].firewall_address == "addr"
    assert analysis.extracted.config.identity.nac_policies[0].user_group == "staff"
    assert not analysis.derived.broken_references


def test_selected_system_sections_keep_source_values():
    config = _analysis('''config ips settings
    set ips-packet-quota 100
    set packet-log-history 30
end
config router setting
    set hostname edge-a
    set show-filter routes
end
config firewall on-demand-sniffer
    edit capture
        set hosts 192.0.2.10
        set interface port1
        set max-packet-count 100
        set ports 80 443
        set protocols 6 17
    next
end
config system affinity-interrupt
    edit 5
        set interrupt irq5
        set affinity-cpumask 0x03
    next
end
config system serial-port
    edit console
    next
end
config firewall region
    edit 7
        set name region-a
        set city 3 4
    next
end
config firewall vendor-mac
    edit 100
        set name vendor-a
        set mac-number 200
        set obsolete 0
    next
end
config system session-helper
    edit 18
        set name ftp
        set protocol 6
        set port 2121
        set future-setting preserve-me
    next
end
''').extracted.config

    assert config.security.ips_settings[0].ips_packet_quota == 100
    assert config.routing.router_settings[0].hostname == "edge-a"
    assert (config.system.on_demand_sniffers[0].hosts, config.system.on_demand_sniffers[0].interface) == ("192.0.2.10", "port1")
    assert config.system.on_demand_sniffers[0].max_packet_count == 100
    assert config.system.on_demand_sniffers[0].ports == [80, 443]
    assert config.system.affinity_interrupts[0].id == 5
    assert config.system.serial_ports[0].name == "console"
    assert config.objects.firewall_regions[0].city == [3, 4]
    assert config.objects.vendor_macs[0].mac_number == 200
    helper = config.firewall.session_helpers[0]
    assert (helper.id, helper.name, helper.protocol, helper.port) == (18, "ftp", 6, 2121)
    assert helper.raw_extra["future-setting"] == "preserve-me"


def test_selected_secret_models_expose_presence_flags_only():
    config = _analysis('''config vpn kmip-server
    edit kmip
        set password kmip-secret
        config server-list
            edit 1
                set server kmip.example.test
                set port 5696
            next
        end
    next
end
config user krb-keytab
    edit service-account
        set principal svc/example
        set ldap-server ldap1
        set keytab keytab-secret
    next
end
config system sdn-proxy
    edit cloud
        set password proxy-secret
        set server proxy.example.test
        set server-port 443
    next
end
''').extracted.config

    assert config.certificates.kmip_servers[0].password_configured
    assert (config.certificates.kmip_servers[0].server_list[0].server, config.certificates.kmip_servers[0].server_list[0].port) == (
        "kmip.example.test", 5696
    )
    assert config.certificates.kerberos_keytabs[0].keytab_configured
    assert (config.certificates.kerberos_keytabs[0].principal, config.certificates.kerberos_keytabs[0].ldap_server) == (
        "svc/example", ["ldap1"]
    )
    assert config.network.sdn_proxies[0].password_configured
    assert (config.network.sdn_proxies[0].server, config.network.sdn_proxies[0].server_port) == ("proxy.example.test", 443)


def test_repeated_ldap_edits_merge_in_order_and_keep_secret_presence_only():
    analysis = _analysis('''config user ldap
    edit "corp-ldap"
        set server 192.0.2.10
    next
end
config user ldap
    edit "corp-ldap"
        set password first-secret
    next
end
config user ldap
    edit "corp-ldap"
        unset password
        set port 636
    next
end
''')

    assert len(analysis.extracted.config.identity.ldap_servers) == 1
    ldap = analysis.extracted.config.identity.ldap_servers[0]
    assert ldap.server == "192.0.2.10"
    assert ldap.port == 636
    assert not ldap.password_configured
    assert "first-secret" not in repr(analysis)


def test_wifi_switch_and_nac_parity_fields_preserve_source_values_and_redact_secrets():
    analysis = _analysis('''config wireless-controller wtp-profile
    edit "FAP231F-custom"
        set ap-country US
        set dtls-policy clear-text
        set login-passwd SUPER_SECRET_AP_PWD
        set comment "Office profile"
        config platform
            set type 231F
        end
    next
end
config wireless-controller wtp
    edit "FP231F-01"
        set admin disable
        set wtp-profile "FAP231F-custom"
        set location "Floor 2"
        set comment "Lobby AP"
        set login-passwd SUPER_SECRET_WTP_PWD
    next
    edit "FP231F-02"
        set wtp-profile "MISSING-PROFILE"
    next
end
config wireless-controller vap
    edit "Corp-SSID"
        set ssid "CorpNet"
        set local-bridging enable
        set vlanid 120
        set security wpa2-only-personal
        set schedule "always"
        set status enable
        set passphrase SUPER_SECRET_WIFI_PASS
    next
end
config wireless-controller wids-profile
    edit "wids-strict"
        set ap-scan enable
        set sensor-mode foreign
        set comment "Rogue detection"
    next
end
config switch-controller managed-switch
    edit "S248E-01"
        set name "Core-SW1"
        set switch-group "Floor-Switches"
        set status enable
        set platform FS-248E
        set sn "S248EF123456"
        set firmware-provision-version "7.4.3"
    next
end
config switch-controller port-policy
    edit "dot1x-port"
        set user-group "staff"
        set guest-vlan "guest-vlan"
        set guest-auth-delay 45
        set mac-auth-bypass enable
        set eap-passthru enable
        set radius-timeout-overwrite enable
    next
end
config switch-controller nac-settings
    set mode local
    set onboarding-vlan "onboarding"
    set hw-vendor "Apple"
    set assign-vlan 200
    set matched-devices 5
end
config user nac-policy
    edit "corp-mac"
        set hw-vendor "Cisco"
        set assign-vlan 300
        set matched-devices 12
        set status enable
    next
end
''')
    config = analysis.extracted.config
    assert config.wireless.wtp_profiles[0].platform == "231F"
    assert config.wireless.wtp_profiles[0].platform_config.type == "231F"
    assert config.wireless.wtp_profiles[0].login_passwd_configured is True
    assert config.wireless.wireless_wtps[0].admin == "disable"
    assert config.wireless.wireless_wtps[0].location == "Floor 2"
    assert config.wireless.wireless_wtps[0].login_passwd_configured is True
    assert config.wireless.wireless_vaps[0].local_bridging == "enable"
    assert config.wireless.wireless_vaps[0].schedule == "always"
    assert config.wireless.wireless_vaps[0].passphrase_configured is True
    assert config.wireless.wids_profiles[0].ap_scan == "enable"
    assert config.switching.managed_switches[0].switch_group == "Floor-Switches"
    assert config.switching.managed_switches[0].status == "enable"
    assert config.switching.managed_switches[0].platform == "FS-248E"
    assert config.switching.managed_switches[0].firmware_provision_version == "7.4.3"
    assert config.switching.switch_port_policies[0].user_group == ["staff"]
    assert config.switching.switch_port_policies[0].guest_vlan == "guest-vlan"
    assert config.switching.switch_port_policies[0].guest_auth_delay == 45
    assert config.switching.switch_port_policies[0].mac_auth_bypass == "enable"
    assert config.switching.switch_port_policies[0].eap_passthru == "enable"
    assert config.switching.switch_port_policies[0].radius_timeout_overwrite == "enable"
    assert len(config.identity.nac_policies) == 2
    assert config.identity.nac_policies[0].assign_vlan == "300"
    assert config.identity.nac_policies[0].matched_devices == 12
    assert config.identity.nac_policies[1].source_path == "switch-controller nac-settings"
    assert config.identity.nac_policies[1].assign_vlan == "200"
    assert config.identity.nac_policies[1].matched_devices == 5
    serialized = str(config.model_dump())
    assert "SUPER_SECRET_" not in serialized
    assert any(
        ref.source_kind == "wireless_wtp" and ref.reference == "MISSING-PROFILE"
        for ref in analysis.derived.broken_references
    )


def test_sdwan_extracts_nested_sla_thresholds_and_rule_ports_without_defaults():
    analysis = _analysis('''config system sdwan
    set status enable
    config zone
        edit "virtual-wan-link"
        next
    end
    config members
        edit 1
            set interface "wan1"
            set gateway 192.0.2.1
            set status enable
        next
    end
    config health-check
        edit "PingCheck"
            set server "8.8.8.8"
            set protocol ping
            set members 1
            config sla
                edit 1
                    set latency-threshold 300
                    set jitter-threshold 40
                    set packetloss-threshold 5
                next
            end
        next
        edit "DnsCheck"
            set system-dns enable
        next
    end
    config service
        edit 1
            set name "VideoConferencing"
            set mode priority
            set link-cost-factor bibandwidth
            set protocol 17
            set start-port 5000
            set end-port 5010
            set health-check "PingCheck"
            set priority-members 1
            set status enable
        next
    end
end
''')
    sdwan = analysis.extracted.config.network.sdwan_settings[0]
    assert sdwan.status == "enable"
    hc = sdwan.health_checks[0]
    assert hc.sla[0].latency_threshold == 300
    assert hc.sla[0].jitter_threshold == 40
    assert hc.sla[0].packetloss_threshold == 5
    assert sdwan.health_checks[1].system_dns == "enable"
    assert sdwan.health_checks[1].protocol is None
    svc = sdwan.services[0]
    assert svc.link_cost_factor == "bibandwidth"
    assert svc.protocol == 17
    assert svc.start_port == 5000
    assert svc.end_port == 5010


def test_fctems_empty_slots_are_preserved_but_excluded_from_reports():
    reporter = FortiGateSourceReporter()
    source = "config endpoint-control fctems\n" + "".join(
        f"    edit {i}\n    next\n" for i in range(1, 8)
    ) + "end\n"
    analysis = reporter.analyze_source(source)
    assert [item.id for item in analysis.extracted.config.identity.forticlient_ems_entries] == list(range(1, 8))
    for defer in (False, True):
        report = reporter.build_preview(analysis, defer_details=defer)
        assert report["sections"]["fctems"] == []
        assert report["summary"]["objects"]["fctems"] == 0
        assert report["summary"]["fctems_inventory"] == {
            "source_slots": 7, "empty_slots": 7, "reportable_entries": 0,
            "server_specified": 0, "partial_configuration": 0, "review_required": 0,
        }
    evidence = reporter.build_preview(analysis, detail_section="source_inventory")["rows"]
    slots = [row for row in evidence if row["source_path"] == "endpoint-control fctems"]
    assert [row["name"] for row in slots] == [str(i) for i in range(1, 8)]


def test_fctems_nonempty_slots_are_retained_in_preview_and_excel():
    from types import SimpleNamespace
    from fwmigrate.vendors.fortigate.export.excel_rows.policies import _fctems_rows

    reporter = FortiGateSourceReporter()
    analysis = reporter.analyze_source("""config endpoint-control fctems
    edit 1
    next
    edit 2
        set server "ems.example.invalid"
        set status disable
    next
    edit 3
        set name "pending"
    next
    edit 4
        set future-setting "evidence"
    next
    edit 5
        unset server
    next
    edit 6
        set cloud-authentication-access-key "synthetic-secret"
    next
end
""")
    config = analysis.extracted.config
    before = config.model_dump()
    report = reporter.build_preview(analysis)
    rows = report["sections"]["fctems"]
    assert [row["id"] for row in rows] == [2, 3, 4, 5, 6]
    assert [row["configuration_state"] for row in rows] == [
        "Server specified", "Partial configuration", "Review required",
        "Review required", "Partial configuration",
    ]
    assert rows[0]["status"] == "disable"
    assert rows[-1]["access_key_configured"] is True
    assert "synthetic-secret" not in str(rows)
    assert report["summary"]["objects"]["fctems"] == len(rows)
    excel = list(_fctems_rows(SimpleNamespace(config=config), ()))
    assert [row["ID"] for row in excel] == [row["id"] for row in rows]
    assert [row["Configuration State"] for row in excel] == [row["configuration_state"] for row in rows]
    assert "synthetic-secret" not in str(excel)
    assert config.model_dump() == before


def test_ips_settings_typed_fields_preview_and_excel():
    from tests.support.workbooks import export_sheet_rows

    source = """config ips settings
    set proxy-inline-ips disable
    set ha-session-pickup security
    set packet-log-memory 256
    set packet-log-post-attack 0
    set future-setting preserve-me
end
"""
    analysis = _analysis(source)
    settings = analysis.extracted.config.security.ips_settings[0]
    assert settings.proxy_inline_ips == "disable"
    assert settings.ha_session_pickup == "security"
    assert settings.packet_log_memory == 256
    assert settings.packet_log_post_attack == 0
    assert settings.ips_packet_quota is None
    for defer in (False, True):
        row = FortiGateSourceReporter().build_preview(analysis, defer_details=defer)["sections"]["ips_settings"][0]
        assert row["proxy_inline_ips"] == "disable"
        assert row["ha_session_pickup"] == "security"
        assert row["packet_log_memory"] == 256
        assert row["packet_log_post_attack"] == 0
        assert "preserve-me" in str(row["additional_settings"])
    rows = export_sheet_rows("fortigate", source, "Source Inventory")
    assert any(
        row.get("Domain") == "ips settings"
        and "proxy-inline-ips" in str(row.get("Setting"))
        and row.get("Value") == "disable"
        for row in rows
    )


def test_ips_settings_vdom_scope_and_missing_values():
    source = """config vdom
    edit root
        config ips settings
            set proxy-inline-ips disable
        end
    next
    edit tenant
        config ips settings
            set proxy-inline-ips enable
        end
    next
end
"""
    analysis = _analysis(source)
    assert {row.vdom: row.proxy_inline_ips for row in analysis.extracted.config.security.ips_settings} == {"root": "disable", "tenant": "enable"}
    assert all(row.packet_log_memory is None for row in analysis.extracted.config.security.ips_settings)
