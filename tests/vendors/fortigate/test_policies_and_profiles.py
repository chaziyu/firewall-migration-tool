from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter

from fwmigrate.vendors.fortigate.transform.address_families import ipv6_dhcp_servers


def test_security_policy_protocol_options_and_per_ip_shaper_are_typed_and_linked():
    source = """config firewall profile-protocol-options
    edit proto
        set comment explicit-profile
        config http
            set ports 8080
            set future-http-option preserve-me
        end
    next
end
config firewall shaper per-ip-shaper
    edit client-limit
        set max-bandwidth 2000
        set max-concurrent-session 5
    next
end
config firewall policy
    edit 1
        set profile-protocol-options proto
        set per-ip-shaper client-limit
    next
end
config firewall security-policy
    edit 41
        set action accept
        set app-category 2 3
        set future-policy-option preserve-me-too
    next
end
"""
    reporter = FortiGateSourceReporter()
    analysis = reporter.analyze_source(source)
    assert analysis.extracted.config.firewall.security_policies[0].policy_id == 41
    assert analysis.extracted.config.firewall.security_policies[0].app_category == [2, 3]
    assert analysis.extracted.config.firewall.security_policies[0].raw_extra["future-policy-option"] == "preserve-me-too"
    assert analysis.extracted.config.security.protocol_options_profiles[0].comment == "explicit-profile"
    assert analysis.extracted.config.network.per_ip_shapers[0].max_bandwidth == 2000
    assert not analysis.derived.broken_references

from io import BytesIO

from openpyxl import load_workbook

from fwmigrate.vendors.fortigate.extraction.coverage import build_typed_source_inventory
from fwmigrate.vendors.fortigate.extraction.extractor import extract_fortigate_config
from fwmigrate.vendors.fortigate.parser import parse_fortigate_config
from fwmigrate.vendors.fortigate.derived import build_derived_views
from fwmigrate.vendors.fortigate.export import export_excel
from fwmigrate.vendors.fortigate.validation.validator import validate_config


def test_priority_source_sections_preserve_explicit_values_and_children():
    source = '''
config vdom
    edit root
        config system settings
            set opmode nat
            set ngfw-mode profile-based
            set central-nat enable
        end
        config system dhcp6 server
            edit 1
                set interface "lan"
                set ip-mode range
                config ip-range
                    edit 2
                        set start-ip 2001:db8::10
                        set end-ip 2001:db8::20
                    next
                end
            next
        end
        config webfilter profile
            edit "users"
                config web
                    set urlfilter-table 8
                    set youtube-restrict strict
                end
            next
        end
    next
end
config system ike
    set dh-keypair-cache enable
    set dh-mode dh-multiprocess
end
config system virtual-switch
    edit "internal"
        set physical-switch "sw0"
        config port
            edit "port1"
                set alias "uplink"
            next
        end
    next
end
config system physical-switch
    edit "sw0"
        set age-enable enable
        set age-val 300
    next
end
config webfilter search-engine
    edit "example"
        set hostname "search.example.com"
        set url "https://search.example.com/"
    next
end
config icap profile
    edit "icap-scan"
        set request enable
        set request-failure bypass
        set request-server "icap-one"
        set timeout 60
        config icap-headers
            edit 3
                set name "X-Device"
                set content "FortiGate"
            next
        end
    next
end
config virtual-patch profile
    edit "patch"
        set severity high critical
        set action block
        set log enable
    next
end
config endpoint-control fctems
    edit 2
        set status enable
        set name "ems-one"
        set server "ems.example.com"
        set https-port 443
        set cloud-authentication-access-key "secret-ems-token"
    next
end
config firewall ssh setting
    set caname "ssh-ca"
    set host-trusted-checking enable
end
config firewall ssh local-key
    edit "proxy-key"
        set source user
        set private-key "private-material"
        set password "private-password"
        set public-key "public-material"
    next
end
config firewall policy
    edit 1
        set name "security-policy"
        set icap-profile "icap-scan"
        set virtual-patch-profile "patch"
        set casb-profile "casb-inline"
    next
end
'''
    extracted = extract_fortigate_config(parse_fortigate_config(source))
    config = extracted.config

    assert config.system.system_settings[0].opmode == "nat"
    assert "opmode" in config.system.system_settings[0].explicit_fields
    assert config.vpn.ike_settings[0].dh_mode == "dh-multiprocess"
    assert ipv6_dhcp_servers(config)[0].ip_ranges[0].start_ip == "2001:db8::10"
    assert config.security.web_filter_profiles[0].web_settings.youtube_restrict == "strict"
    assert config.switching.virtual_switches[0].ports[0].name == "port1"
    assert config.switching.physical_switches[0].age_val == 300
    assert config.security.web_filter_search_engines[0].hostname == "search.example.com"
    assert config.security.icap_profiles[0].request_failure == "bypass"
    assert config.security.icap_profiles[0].headers[0].name == "X-Device"
    assert config.security.virtual_patch_profiles[0].severity == ["high", "critical"]
    assert config.firewall.firewall_policies[0].icap_profile == "icap-scan"
    assert config.firewall.firewall_policies[0].virtual_patch_profile == "patch"
    assert config.firewall.firewall_policies[0].casb_profile == "casb-inline"
    assert config.identity.forticlient_ems_entries[0].https_port == 443
    assert config.identity.forticlient_ems_entries[0].access_key_configured
    assert config.certificates.ssh_settings[0].caname == "ssh-ca"
    assert config.certificates.ssh_local_keys[0].private_key_configured
    assert config.certificates.ssh_local_keys[0].password_configured
    assert config.certificates.ssh_local_keys[0].public_key_configured
    serialized = config.model_dump_json()
    assert "secret-ems-token" not in serialized
    assert "private-material" not in serialized
    assert "private-password" not in serialized
    assert "public-material" not in serialized

    inventory = build_typed_source_inventory(config)
    assert inventory["system settings"]
    assert inventory["system dhcp6 server ip-range"]
    assert inventory["webfilter profile web"]
    assert inventory["icap profile icap-headers"]
    assert inventory["virtual-patch profile"]
    assert inventory["endpoint-control fctems"]
    assert inventory["firewall ssh local-key"]


def test_switch_lldp_qos_and_vlan_preview_sections_have_excel_tabs():
    source = '''
config switch-controller lldp-profile
    edit "lldp-site"
        set med-tlvs inventory-management
        set auto-isl enable
    next
end
config switch-controller qos qos-policy
    edit "qos-site"
        set default-cos 3
        set queue-policy "queues"
    next
end
config switch-controller vlan-policy
    edit "vlan-site"
        set description "access VLAN policy"
        set allowed-vlans "10" "20"
        set untagged-vlans "30"
    next
end
'''
    extracted = extract_fortigate_config(parse_fortigate_config(source))
    derived = build_derived_views(extracted.config)
    validation = validate_config(extracted.config, derived=derived)
    output = BytesIO()
    export_excel(extracted=extracted, derived=derived, validation=validation, output=output)
    output.seek(0)
    workbook = load_workbook(output, data_only=True)

    assert workbook["Switch LLDP Profiles"].cell(4, 1).value == "lldp-site"
    assert workbook["Switch QoS Policies"].cell(4, 1).value == "qos-site"
    assert workbook["Switch VLAN Policies"].cell(4, 1).value == "vlan-site"

import io




def test_protocol_settings_are_scoped_accounted_and_reported():
    source = '''config system dns
 set primary 192.0.2.53
end
config system ntp
 set ntpsync enable
 config ntpserver
  edit 1
   set server ntp.example.test
  next
 end
end
config vdom
 edit branch
  config firewall profile-protocol-options
   edit scan
    config http
     set ports 80 8080
     set status disable
     set future-setting retained
     unset scan-bzip2
    end
    config dns
     set status enable
    end
   next
  end
  config antivirus profile
   edit av
    config http
     set av-scan block
    end
   next
  end
 next
 edit other
  config firewall profile-protocol-options
   edit scan
    config http
     set status enable
    end
   next
  end
 next
end
'''
    reporter = FortiGateSourceReporter()
    analysis = reporter.analyze_source(source)
    first, second = analysis.extracted.config.security.protocol_options_profiles
    http = first.protocols[0]
    assert (first.vdom, second.vdom) == ("branch", "other")
    assert http.protocol == "http" and http.ports == [80, 8080]
    assert http.status == "disable" and http.raw_extra["future-setting"] == "retained"
    assert "scan-bzip2" in http.unset_fields
    assert second.protocols[0].status == "enable"
    report = reporter.build_preview(analysis)
    records = report["sections"]["source_inventory"]
    for path in ("system dns", "system ntp", "system ntp ntpserver", "antivirus profile http", "firewall profile-protocol-options http", "firewall profile-protocol-options dns"):
        rows = [row for row in records if row["source_path"] == path]
        assert rows and all(row["extraction_status"].startswith("TYPED") for row in rows)
    assert report["sections"]["protocol_options"][0]["protocols"][0]["status"] == "disable"
    assert report["sections"]["antivirus_profiles"][0]["protocols"][0]["av_scan"] == "block"
    output = io.BytesIO()
    reporter.export_excel(analysis, output)
    output.seek(0)
    workbook = load_workbook(output, data_only=True)
    for sheet, expected in (("Protocol Options", "8080"), ("Antivirus Profiles", "block")):
        values = [str(cell.value) for row in workbook[sheet].iter_rows(min_row=4) for cell in row]
        assert any(expected in value for value in values)


def test_repeated_protocol_profiles_merge_child_commands():
    source = '''config firewall profile-protocol-options
 edit scan
  config http
   set status enable
   set ports 80
  end
 next
 edit scan
  config http
   set status disable
   unset ports
  end
 next
end
'''
    reporter = FortiGateSourceReporter()
    analysis = reporter.analyze_source(source)
    assert len(analysis.extracted.config.security.protocol_options_profiles) == 1
    http = analysis.extracted.config.security.protocol_options_profiles[0].protocols[0]
    assert http.status == "disable" and http.ports == [] and "ports" in http.unset_fields
    assert len([r for r in analysis.extracted.source_objects if r.source_path.endswith("options http")]) == 2


def test_dlp_filepattern_accepts_symbolic_and_numeric_types():
    source = '''config dlp filepattern
 edit 1
  config entries
   edit test
    set file-type bat 7
   next
  end
 next
end
'''
    reporter = FortiGateSourceReporter()
    analysis = reporter.analyze_source(source)
    entry = analysis.extracted.config.security.dlp_dependencies[0].children[0]
    assert entry.file_type == ["bat", 7]
    assert "unparsed_file-type" not in entry.raw_extra
    output = io.BytesIO()
    reporter.export_excel(analysis, output)
    output.seek(0)
    workbook = load_workbook(output, data_only=True)
    assert any("bat" in str(cell.value) for row in workbook["DLP Dependencies"].iter_rows(min_row=4) for cell in row)


def test_network_settings_and_collector_reach_preview_and_excel():
    source = '''config system interface
 edit port1
  set netflow-sampler both
  set speed 1000full
  set src-check disable
  set secondary-IP enable
  set ip-managed-by-fortiipam disable
 next
end
config system netflow
 config collectors
  edit 1
   set collector-ip 192.0.2.4
   set collector-port 2055
  next
 end
end
config vpn ipsec phase1-interface
 edit tunnel
  set peertype any
  set net-device disable
  set transport tcp
 next
end
config system sdwan
 config health-check
  edit test
   set probe-timeout 1000
  next
 end
end
'''
    reporter = FortiGateSourceReporter()
    analysis = reporter.analyze_source(source)
    config = analysis.extracted.config
    assert config.network.interfaces[0].netflow_sampler == "both"
    assert config.network.interfaces[0].secondary_ip == "enable"
    assert config.network.interfaces[0].raw_extra["secondary-IP"] == "enable"
    assert config.network.interfaces[0].raw_extra["src-check"] == "disable"
    assert config.logging.netflow_settings[0].collectors[0].collector_port == 2055
    assert config.vpn.ipsec_phase1[0].transport == "tcp"
    assert config.vpn.ipsec_phase1[0].raw_extra["transport"] == "tcp"
    assert config.network.sdwan_settings[0].health_checks[0].probe_timeout == 1000
    report = reporter.build_preview(analysis)
    assert report["sections"]["vpn_tunnels"][0]["transport"] == "tcp"
    assert report["sections"]["system_netflow"][0]["collectors"][0]["collector_port"] == 2055
    output = io.BytesIO()
    reporter.export_excel(analysis, output)
    output.seek(0)
    workbook = load_workbook(output, data_only=True)
    for sheet, value in (("Interfaces", "both"), ("VPN Phase 1", "tcp"), ("SD-WAN Health Checks", 1000), ("NetFlow Collectors", 2055)):
        assert any(cell.value == value for row in workbook[sheet].iter_rows(min_row=4) for cell in row)


def test_netflow_repeated_collector_edits_merge_and_stay_scoped():
    source = '''config vdom
 edit branch
  config system netflow
   config collectors
    edit 1
     set collector-ip 192.0.2.1
     set collector-port 2055
    next
    edit 1
     set collector-port 9995
    next
   end
  end
 next
 edit other
  config system netflow
   config collectors
    edit 1
     set collector-ip 198.51.100.1
    next
   end
  end
 next
end
'''
    analysis = FortiGateSourceReporter().analyze_source(source)
    branch, other = analysis.extracted.config.logging.netflow_settings
    assert branch.vdom == "branch" and other.vdom == "other"
    assert len(branch.collectors) == 1
    assert (branch.collectors[0].collector_ip, branch.collectors[0].collector_port) == ("192.0.2.1", 9995)
    assert other.collectors[0].collector_ip == "198.51.100.1"
    assert len([r for r in analysis.extracted.source_objects if r.source_path == "system netflow collectors"]) == 3
