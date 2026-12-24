"""Tests for FortiGate Portable CLI selective export, secret guarding, and interface remap."""

from __future__ import annotations

from fwmigrate.vendors.fortigate.portable_cli import build_fortigate_portable_cli


SAMPLE_MULTI_VDOM = """#config-version=FG100E-7.2.9-FW-build1688-240101
config global
    config system global
        set hostname "hq-fg100e"
        set admin-sport 8443
    end
    config system interface
        edit "wan1"
            set ip 203.0.113.10 255.255.255.0
        next
        edit "internal"
            set ip 10.10.0.1 255.255.255.0
        next
    end
    config system ha
        set group-name "hq-ha"
        set password ENC AAAA1111BBBB2222CCCC3333
        set hbdev "ha1" 50
    end
end
config vdom
    edit "root"
        config firewall address
            edit "wan1-dmz-host"
                set subnet 10.20.1.5 255.255.255.255
                set comment "do not touch wan1 text"
            next
        end
        config firewall policy
            edit 1
                set name "Allow-Outbound"
                set srcintf "internal"
                set dstintf "wan1"
                set srcaddr "wan1-dmz-host"
                set dstaddr "all"
                set service "ALL"
                set action accept
                set custom-raw-knob "preserve-me"
            next
        end
    next
    edit "branch"
        config firewall address
            edit "branch-net"
                set subnet 10.30.0.0 255.255.255.0
            next
        end
        config vpn ipsec phase1-interface
            edit "branch-vpn"
                set interface "wan1"
                set remote-gw 198.51.100.2
                set psksecret "SuperSecretPSK!"
            next
        end
        config router static
            edit 1
                set dst 0.0.0.0 0.0.0.0
                set gateway 203.0.113.1
                set device "wan1"
            next
        end
    next
end
"""


def test_portable_cli_defaults_exclude_system_ha_and_interfaces_and_order_blocks():
    result = build_fortigate_portable_cli(SAMPLE_MULTI_VDOM)
    block_ids = [b["id"] for b in result["blocks"]]
    assert block_ids == ["objects", "routing_sdwan", "policies"]
    assert "system ha" not in result["combined_cli"]
    assert "system interface" not in result["combined_cli"]
    assert 'set custom-raw-knob "preserve-me"' in result["combined_cli"]
    assert result["vdoms"] == ["root", "branch"]
    assert set(result["discovered_interfaces"]) >= {"wan1", "internal", "ha1"}
    assert result["warnings"]  # Interfaces excluded warning expected.


def test_portable_cli_secret_modes_guard_passwords_psks_and_certs():
    raw = """config vpn ipsec phase1-interface
    edit "t1"
        set interface "wan1"
        set psksecret "TopSecretPsk!"
    next
end
config system admin
    edit "netadmin"
        set password ENC ABCDEFGHIJKLMNOP123456
    next
end
config vpn certificate local
    edit "cert1"
        set private-key "-----BEGIN PRIVATE KEY-----
MIIBVQIBADANBgkqhkiG9w0BAQ
-----END PRIVATE KEY-----"
    next
end
"""
    commented = build_fortigate_portable_cli(
        raw,
        categories=["vpn", "system_ha"],
        secret_mode="comment_todo",
    )
    assert "TopSecretPsk!" not in commented["combined_cli"]
    assert "ABCDEFGHIJKLMNOP123456" not in commented["combined_cli"]
    assert "MIIBVQIBADANBgkqhkiG9w0BAQ" not in commented["combined_cli"]
    assert '# [SET MANUALLY] set psksecret "<enter-secret>"' in commented["combined_cli"]
    assert '# [SET MANUALLY] set password "<enter-secret>"' in commented["combined_cli"]
    assert '# [SET MANUALLY] set private-key "<paste-pem-block>"' in commented["combined_cli"]
    assert len(commented["skipped_secrets"]) == 3

    omitted = build_fortigate_portable_cli(
        raw,
        categories=["vpn", "system_ha"],
        secret_mode="omit",
    )
    assert "psksecret" not in omitted["combined_cli"]
    assert "set password" not in omitted["combined_cli"]
    assert "private-key" not in omitted["combined_cli"]
    assert len(omitted["skipped_secrets"]) == 3

    redacted = build_fortigate_portable_cli(
        raw,
        categories=["vpn", "system_ha"],
        secret_mode="redact_marker",
    )
    assert 'set psksecret "<REDACTED>"' in redacted["combined_cli"]
    assert 'set private-key "-----REDACTED PEM-----"' in redacted["combined_cli"]
    assert any("<REDACTED>" in w for w in redacted["warnings"])


def test_portable_cli_filters_vdom_strips_wrapper_and_remaps_interfaces_safely():
    result = build_fortigate_portable_cli(
        SAMPLE_MULTI_VDOM,
        categories=["objects", "policies"],
        vdoms=["root"],
        strip_vdom_wrapper=True,
        interface_map={"wan1": "port1", "internal": "port2"},
    )
    cli = result["combined_cli"]
    assert "config vdom" not in cli
    assert "branch-net" not in cli
    assert 'edit "wan1-dmz-host"' in cli
    assert 'set comment "do not touch wan1 text"' in cli
    assert 'set srcaddr "wan1-dmz-host"' in cli
    assert 'set srcintf "port2"' in cli
    assert 'set dstintf "port1"' in cli
    assert cli.startswith("config firewall address\n")


def test_portable_cli_handles_redacted_upload_and_missing_objects_warning():
    pre_redacted = """config firewall policy
    edit 1
        set srcintf "wan1"
        set dstintf "port2"
        set srcaddr "all"
        set dstaddr "all"
        set service "ALL"
        set action accept
    next
end
config firewall address
    edit "a1"
        set subnet 10.0.0.1 255.255.255.255
    next
end
config user local
    edit "alice"
        set type password
        set passwd "[REDACTED]"
    next
end
"""
    res = build_fortigate_portable_cli(
        pre_redacted,
        categories=["policies", "users_auth"],
        secret_mode="comment_todo",
    )
    assert '# [SET MANUALLY] set passwd "<enter-secret>"' in res["combined_cli"]
    assert "[REDACTED]" not in res["combined_cli"]
    assert any("without Objects" in w for w in res["warnings"])
