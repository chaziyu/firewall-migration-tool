from __future__ import annotations

import unittest
from fwmigrate.vendors.fortigate.section_registry import (
    SECTION_REGISTRY,
    get_section_spec,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.parser import parse_fortigate_config


def test_section_index_preserves_order_and_vdom_context():
    tree = parse_fortigate_config(
        """
config firewall address
    edit root-address
    next
end
config vdom
    edit tenant-a
        config firewall address
            edit a-address
            next
            edit a-second
            next
        end
        config system interface
            edit port1
                config secondaryip
                    edit 1
                    next
                end
            next
        end
    next
    edit tenant-b
        config firewall address
            edit b-address
            next
        end
    next
end
"""
    )

    index = SectionIndex.build(tree)

    assert [entry.node.name for entry in index.entries] == [
        "firewall address",
        "firewall address",
        "system interface",
        "secondaryip",
        "firewall address",
    ]
    assert [source.edit.name for source in index.iter_edits("firewall address")] == [
        "root-address",
        "a-address",
        "a-second",
        "b-address",
    ]
    assert [source.vdom for source in index.iter_edits("firewall address")] == [
        "root",
        "tenant-a",
        "tenant-a",
        "tenant-b",
    ]
    assert index.entries[3].source_path == "system interface secondaryip"
    assert index.entries[3].parent_objects == ("port1",)
    assert [entry.source_path for entry in index.source_entries] == [
        "firewall address",
        "firewall address",
        "system interface",
        "system interface secondaryip",
        "firewall address",
    ]


def test_section_index_keeps_empty_sections_and_excludes_vdom_control_node():
    tree = parse_fortigate_config(
        """
config vdom
    edit root
        config empty section
        end
    next
end
"""
    )

    index = SectionIndex.build(tree)

    assert [entry.node.name for entry in index.entries] == ["empty section"]
    assert list(index.iter_configs("empty section"))[0].vdom == "root"
    assert list(index.iter_edits("empty section")) == []


def test_section_index_keeps_duplicate_sections_and_source_order():
    tree = parse_fortigate_config(
        """
config system sdwan
    set status enable
end
config firewall address
    edit first
    next
end
config vdom
    edit tenant-a
        config system sdwan
            set status disable
        end
        config firewall address
            edit second
            next
        end
    next
end
config system sdwan
    set status disable
end
"""
    )

    index = SectionIndex.build(tree)

    configs = list(index.iter_configs("system sdwan"))
    assert [config.vdom for config in configs] == [
        "root",
        "tenant-a",
        "root",
    ]
    assert [config.config.commands[0].values for config in configs] == [
        ["enable"],
        ["disable"],
        ["disable"],
    ]

    edits = list(index.iter_edits("firewall address"))
    assert [edit.edit.name for edit in edits] == ["first", "second"]
    assert [edit.vdom for edit in edits] == ["root", "tenant-a"]


def test_section_index_returns_empty_for_unregistered_sections():
    tree = parse_fortigate_config(
        """
config system interface
end
"""
    )

    index = SectionIndex.build(tree)

    assert list(index.iter_configs("not registered")) == []
    assert list(index.iter_edits("not registered")) == []


def test_section_index_preserves_both_orders_for_mixed_children_and_edits():
    tree = parse_fortigate_config("""config outer
    config direct
    end
    edit object
        config nested
        end
    next
end
""")

    index = SectionIndex.build(tree)

    assert [entry.source_path for entry in index.entries] == ["outer", "outer direct", "outer nested"]
    assert [entry.source_path for entry in index.source_entries] == ["outer", "outer nested", "outer direct"]


class SectionRegistryTest(unittest.TestCase):
    def test_public_registry_is_read_only(self):
        self.assertIsNotNone(get_section_spec("system interface"))

        with self.assertRaises(TypeError):
            SECTION_REGISTRY["test"] = get_section_spec("system interface")

from fwmigrate.collection.snapshot import sanitize_source
from fwmigrate.vendors.fortigate.extraction.coverage import (
    build_typed_source_identity_index,
    build_typed_source_inventory,
    find_typed_source_object,
)
from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter


_SAMPLE_PEM = (
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtest\n"
    "-----END CERTIFICATE-----"
)


def test_certificates_local_in_logging_and_saml_are_typed_and_redact_private_keys():
    source = f"""config vpn certificate local
    edit "gw-cert"
        set private-key "-----BEGIN ENCRYPTED PRIVATE KEY-----
SUPER-SECRET-PRIVATE-KEY-BODY
-----END ENCRYPTED PRIVATE KEY-----"
        set certificate "{_SAMPLE_PEM}"
        set password "CERT-SECRET-PASS"
    next
end
config vpn certificate ca
    edit "corp-ca"
        set certificate "{_SAMPLE_PEM}"
    next
end
config vpn certificate remote
    edit "peer-cert"
        set certificate "{_SAMPLE_PEM}"
    next
end
config firewall local-in-policy
    edit 1
        set intf "wan1"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set service "HTTPS" "SSH"
        set schedule "always"
    next
end
config firewall local-in-policy6
    edit 2
        set intf "wan1"
        set srcaddr "all"
        set dstaddr "all"
        set action deny
        set service "ALL"
        set schedule "always"
    next
end
config log fortianalyzer setting
    set status enable
    set server "10.0.0.50"
end
config log fortiguard setting
    set status disable
end
config system storage
    edit "HD1"
        set status enable
        set media-status enable
        set size 102400
    next
end
config user saml
    edit "okta-saml"
        set cert "gw-cert"
        set entity-id "https://fw.example.test/saml/metadata"
        set idp-cert "peer-cert"
    next
end
config file-filter profile
    edit "ff-1"
    next
end
config emailfilter profile
    edit "ef-1"
    next
end
config waf profile
    edit "waf-1"
    next
end
config firewall policy
    edit 10
        set srcintf "wan1"
        set dstintf "wan1"
        set srcaddr "all"
        set dstaddr "all"
        set service "ALL"
        set schedule "always"
        set action accept
        set file-filter-profile "ff-1"
        set emailfilter-profile "ef-1"
        set waf-profile "waf-1"
    next
end
"""
    sanitized = sanitize_source("fortigate", source)
    assert "SUPER-SECRET-PRIVATE-KEY-BODY" not in sanitized
    assert "CERT-SECRET-PASS" not in sanitized

    analysis = FortiGateSourceReporter().analyze_source(sanitized)
    config = analysis.extracted.config
    dumped = config.model_dump_json()
    assert "SUPER-SECRET-PRIVATE-KEY-BODY" not in dumped
    assert "CERT-SECRET-PASS" not in dumped

    assert [(c.name, c.store, c.private_key_configured, c.password_configured) for c in config.certificates.certificates] == [
        ("gw-cert", "local", True, True),
        ("corp-ca", "ca", False, False),
        ("peer-cert", "remote", False, False),
    ]
    assert "BEGIN CERTIFICATE" in (config.certificates.certificates[0].certificate or "")

    assert len(config.firewall.local_in_policies) == 2
    assert config.firewall.local_in_policies[0].address_family == "ipv4"
    assert config.firewall.local_in_policies[0].intf == ["wan1"]
    assert config.firewall.local_in_policies[0].service == ["HTTPS", "SSH"]
    assert config.firewall.local_in_policies[1].address_family == "ipv6"
    assert config.firewall.local_in_policies[1].action == "deny"

    assert config.logging.fortianalyzer_settings[0].status == "enable"
    assert config.logging.fortianalyzer_settings[0].server == "10.0.0.50"
    assert config.logging.log_fortiguard_settings[0].status == "disable"
    assert config.system.system_storage_entries[0].size == 102400
    assert config.identity.saml_servers[0].entity_id == "https://fw.example.test/saml/metadata"

    pol = config.firewall.firewall_policies[0]
    assert pol.file_filter_profile == "ff-1"
    assert pol.emailfilter_profile == "ef-1"
    assert pol.waf_profile == "waf-1"

    inventory = build_typed_source_inventory(config)
    identity_index = build_typed_source_identity_index(inventory)
    for record in analysis.extracted.source_objects:
        assert find_typed_source_object(identity_index, record) is not None, record.source_path

"""Tests for Phase 2 FortiGate extraction, coverage, and preview parity."""


from fwmigrate.vendors.fortigate.extraction.coverage import (
    extraction_status,
    supports_path,
)


_FG_PARITY_CONF = """#config-version=FGT60F-7.4.4-FW-build2662-240501:opmode=0:vdom=0:user=admin
config system interface
    edit "mgmt"
        set vdom "root"
        set dedicated-to management
        set ip 192.168.100.1 255.255.255.0
        set mtu-override enable
        set dhcp-relay-service enable
        set allowaccess https ssh ping
        config ipv6
            set ip6-mode static
            set ip6-address 2001:db8:1::1/64
            set ip6-allowaccess ping https
        end
    next
end
config system password-policy
    set status enable
    set apply-to admin-password ipsec-preshared-key
    set minimum-length 12
    set min-upper-case-letter 1
    set min-lower-case-letter 1
    set min-number 1
    set min-non-alphanumeric 1
    set expire-status enable
    set expire-day 90
    set reuse-password disable
end
config log setting
    set fwpolicy-implicit-log enable
    set brief-traffic-format enable
    set local-out-ioc-detection enable
end
config log threat-weight
    set status enable
    set blocked-connection medium
    config level
        set low 5
        set medium 10
        set high 30
        set critical 50
    end
    config ips
        set info-severity off
        set critical-severity critical
    end
    config malware
        set botnet-connection high
        set virus-infected critical
    end
    config web
        edit 1
            set category 26
            set level high
        next
    end
    config application
        edit 1
            set category 15
            set level medium
        next
    end
end
config log fortianalyzer2 setting
    set status enable
    set server "10.20.30.40"
end
config firewall local-in-policy
    edit 1
        set intf "mgmt"
        set srcaddr "all"
        set dstaddr "all"
        set service "HTTPS"
        set action accept
        set schedule "always"
        set status enable
    next
end
config vpn certificate local
    edit "mgmt-cert"
        set private-key "-----BEGIN ENCRYPTED PRIVATE KEY-----
SECRET-KEY-SHOULD-NOT-LEAK
-----END ENCRYPTED PRIVATE KEY-----"
        set comments "Management cert"
    next
end
"""


def test_fortigate_phase2_parity_extraction_coverage_and_preview():
    reporter = FortiGateSourceReporter()
    analysis = reporter.analyze_source(_FG_PARITY_CONF)
    extracted = analysis.extracted
    cfg = extracted.config

    # Interface parity: dedicated-to, mtu-override, dhcp-relay-service, nested ipv6
    assert len(cfg.network.interfaces) == 1
    mgmt = cfg.network.interfaces[0]
    assert mgmt.dedicated_to == "management"
    assert mgmt.mtu_override == "enable"
    assert mgmt.dhcp_relay_service == "enable"
    assert mgmt.ipv6 is not None
    assert mgmt.ipv6.ip6_mode == "static"
    assert mgmt.ipv6.ip6_address == "2001:db8:1::1/64"
    assert mgmt.ipv6.ip6_allowaccess == ["ping", "https"]

    # System password-policy
    assert len(cfg.identity.system_password_policies) == 1
    pp = cfg.identity.system_password_policies[0]
    assert pp.status == "enable"
    assert pp.apply_to == ["admin-password", "ipsec-preshared-key"]
    assert pp.minimum_length == 12
    assert pp.expire_day == 90
    assert pp.reuse_password == "disable"

    # Log setting brief-traffic-format scalar (not int)
    assert len(cfg.logging.log_settings) == 1
    assert cfg.logging.log_settings[0].brief_traffic_format == "enable"
    assert cfg.logging.log_settings[0].local_out_ioc_detection == "enable"

    # Log threat-weight nested blocks
    assert len(cfg.logging.log_threat_weights) == 1
    tw = cfg.logging.log_threat_weights[0]
    assert tw.status == "enable"
    assert tw.level is not None and tw.level.critical == 50
    assert tw.ips is not None and tw.ips.critical_severity == "critical"
    assert tw.malware is not None and tw.malware.botnet_connection == "high"
    assert len(tw.web) == 1 and tw.web[0].category == 26 and tw.web[0].level == "high"
    assert len(tw.application) == 1 and tw.application[0].category == 15

    # Multi-FortiAnalyzer setting
    assert len(cfg.logging.fortianalyzer_settings) == 1
    assert cfg.logging.fortianalyzer_settings[0].target_name == "fortianalyzer2"
    assert cfg.logging.fortianalyzer_settings[0].server == "10.20.30.40"

    # Zero MODEL_GAP / SOURCE_ONLY across all new sections
    typed = build_typed_source_inventory(cfg)
    index = build_typed_source_identity_index(typed)
    statuses = [
        extraction_status(supports_path(rec.source_path), find_typed_source_object(index, rec), rec)
        for rec in extracted.source_objects
    ]
    assert "MODEL_GAP" not in statuses
    assert "SOURCE_ONLY" not in statuses

    # Preview includes new sections and redacts certificate secrets
    report = reporter.build_preview(analysis)
    sections = report["sections"]
    assert sections["interfaces"][0]["dedicated_to"] == "management"
    assert sections["interfaces"][0]["ipv6_address"] == "2001:db8:1::1/64"
    assert len(sections["system_password_policies"]) == 1
    assert len(sections["fortianalyzer_settings"]) == 1
    assert len(sections["local_in_policies"]) == 1
    assert len(sections["certificates"]) == 1
    assert sections["certificates"][0]["private_key_configured"] is True
    assert "SECRET-KEY-SHOULD-NOT-LEAK" not in str(report)
