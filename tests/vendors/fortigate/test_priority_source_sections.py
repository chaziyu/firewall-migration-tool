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

    assert config.system_settings[0].opmode == "nat"
    assert "opmode" in config.system_settings[0].explicit_fields
    assert config.system_ike[0].dh_mode == "dh-multiprocess"
    assert config.dhcp6_servers[0].ip_ranges[0].start_ip == "2001:db8::10"
    assert config.webfilter_profiles[0].web_settings.youtube_restrict == "strict"
    assert config.virtual_switches[0].ports[0].name == "port1"
    assert config.physical_switches[0].age_val == 300
    assert config.webfilter_search_engines[0].hostname == "search.example.com"
    assert config.icap_profiles[0].request_failure == "bypass"
    assert config.icap_profiles[0].headers[0].name == "X-Device"
    assert config.virtual_patch_profiles[0].severity == ["high", "critical"]
    assert config.policies[0].icap_profile == "icap-scan"
    assert config.policies[0].virtual_patch_profile == "patch"
    assert config.policies[0].casb_profile == "casb-inline"
    assert config.fctems[0].https_port == 443
    assert config.fctems[0].access_key_configured
    assert config.ssh_settings[0].caname == "ssh-ca"
    assert config.ssh_local_keys[0].private_key_configured
    assert config.ssh_local_keys[0].password_configured
    assert config.ssh_local_keys[0].public_key_configured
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
