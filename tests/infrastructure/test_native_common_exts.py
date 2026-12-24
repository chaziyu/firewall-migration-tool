"""Parity tests for _sanitize_native and _ip_native C++17 extensions vs Python fallbacks."""

from __future__ import annotations

import pytest

pytestmark = [pytest.mark.native, pytest.mark.parity]

from fwmigrate.analysis.objects import ip_match as ip_match_mod
from fwmigrate.conversion.cisco_asa_to_fortigate.semantics import address_space as fg_address_space_mod
from fwmigrate.conversion.cisco_asa_to_palo_alto.semantics import address_space as pa_address_space_mod
from fwmigrate.sanitization import _sanitize_native
from fwmigrate.sanitization import config_anonymizer as sanitizer_mod, secret_redaction as sanitize_mod
from fwmigrate.analysis.objects import _ip_native


def test_native_extensions_loaded():
    assert _sanitize_native is not None
    assert _ip_native is not None


@pytest.mark.parametrize(
    "key",
    [
        "password",
        "PasswordHash",
        "apiKey",
        "api_key",
        "authpwd",
        "privpwd",
        "activation-key",
        "privateKeyData",
        "custom-credential-value",
        "sic-password-extra",
        "community",
        "community-type",
        "vpn-community-type",
        "key-length",
        "password-date",
        "ssh-key",
        "hostname",
        "description",
        "bind_password",
        "ddns_key",
        "agentUserOverrideKey",
        "pässword",
    ],
)
def test_is_sensitive_key_parity(key: str):
    assert sanitize_mod.is_sensitive_key(key) == sanitize_mod._py_is_sensitive_key(key)


@pytest.mark.parametrize(
    "text",
    [
        "",
        "   \t\n ",
        "interface GigabitEthernet0/0\n nameif inside\n ip address 10.0.0.1 255.255.255.0\n",
        "ntp authentication-key 1 md5 SuperSecretKey123",
        "snmp-server user admin v3 auth sha-256 AuthPass123 priv aes 256 PrivPass456",
        "snmp-server user monitor v3 auth md5 'quoted secret' priv 3des \"priv quoted\"",
        "Authorization: Bearer tok123456\nSet-Cookie: session=abc\nX-CHKP-SID: sid999",
        "username admin password 0 PlainPass\nenable secret 7 1234567890",
        'set system admin password plain-text "my secret"\nset vpn psk ascii abc123',
        "ssh-key rsa 2048",
        '{"password": "secret value", \'token\': \'abc\', "name": "ok"}',
        "<config><system><phash>$1$secret$</phash><hostname>fw1</hostname></system></config>",
        '<entry name="u1" password="s3cr3t" bind-password=plain><secret>val</secret></entry>',
        "<config><password>unclosed_secret",
        "<config><secret><inner>nested</inner></secret></config>",
        "password 0 non_ascii_päss",
    ],
)
def test_sanitize_raw_text_and_xml_parity(text: str):
    assert sanitize_mod.sanitize_raw_text(text) == sanitize_mod._py_sanitize_raw_text(text)
    assert sanitize_mod._sanitize_xml_secret_text(text) == sanitize_mod._py_sanitize_xml_secret_text(text)


@pytest.mark.parametrize(
    "raw",
    [
        None,
        "",
        "   ",
        "10.0.0.1",
        " 192.168.1.50 ",
        "10.1.0.0/24",
        "10.1.0.5/32",
        "0.0.0.0/0",
        "10.0.0.1/08",
        "10.1.0.5/255.255.255.0",
        "10.1.0.5 255.255.255.0",
        "10.1.0.5   255.255.255.128",
        "10.0.0.10-10.0.0.20",
        "10.0.0.20 - 10.0.0.10",
        "10.0.0.1\u201310.0.0.5",
        "010.0.0.1",
        "256.0.0.1",
        "10.0.0.1/33",
        "10.0.0.1 255.0.255.0",
        "web-server-01",
        "2001:db8::1/64",
    ],
)
def test_parse_ipv4_range_parity(raw: str | None):
    assert ip_match_mod.parse_ipv4_range(raw) == ip_match_mod._py_parse_ipv4_range(raw)


@pytest.mark.parametrize(
    "address_space_mod",
    [fg_address_space_mod, pa_address_space_mod],
    ids=["cisco_asa_to_fortigate", "cisco_asa_to_palo_alto"],
)
def test_interval_algebra_and_address_space_parity(address_space_mod, monkeypatch):
    assert address_space_mod._ip_native is not None

    def _run_suite():
        cls = address_space_mod.AddressSpace
        a = cls.from_cidr("10.0.0.0/23").union(cls.from_host("10.0.2.0"))
        adj = cls.from_cidr("10.0.3.0/24").union(cls.from_cidr("10.0.4.0/24"))
        b = cls.from_range("10.0.0.100", "10.0.1.50")
        disjoint = cls.from_cidr("192.168.1.0/24")
        unk = cls.unknown("ipv4", "FQDN")
        diff = a.difference(b)
        inter = a.intersection(b)
        return {
            "union_cidrs": a.union(adj).to_cidrs(),
            "inter_cidrs": inter.to_cidrs(),
            "diff_cidrs": diff.to_cidrs(),
            "overlap_true": a.overlaps(b),
            "overlap_false": a.overlaps(disjoint),
            "overlap_unknown": a.overlaps(unk),
            "subset_true": b.is_subset_of(a),
            "subset_false": a.is_subset_of(b),
            "contains": (
                diff.contains_ip("10.0.0.99"),
                diff.contains_ip("10.0.0.100"),
                diff.contains_ip("10.0.1.51"),
            ),
        }

    native_result = _run_suite()
    assert native_result["overlap_true"] is address_space_mod.TriState.TRUE
    assert native_result["overlap_false"] is address_space_mod.TriState.FALSE
    assert native_result["overlap_unknown"] is address_space_mod.TriState.UNKNOWN
    assert native_result["subset_true"] is address_space_mod.TriState.TRUE
    assert native_result["subset_false"] is address_space_mod.TriState.FALSE

    monkeypatch.setattr(address_space_mod, "_ip_native", None)
    py_result = _run_suite()
    assert native_result == py_result

    sample = address_space_mod.AddressSpace.from_cidr("10.0.0.0/23")
    sub = address_space_mod.AddressSpace.from_range("10.0.0.100", "10.0.1.50")
    cuts = _ip_native.partition_intervals_u64(sample.intervals, [sub.intervals])
    assert len(cuts) == 3
    assert _ip_native.intervals_overlap_u64([(10, 20)], [(21, 30)]) is False
    assert _ip_native.intervals_overlap_u64([(10, 20)], [(20, 30)]) is True


def test_bulk_config_sanitizer_parity(monkeypatch):
    fg_cfg = """# customer comment
config system global
    set hostname "prod-fw-01"
end
config firewall address
    edit "Corp_Web"
        set subnet 198.51.100.10 255.255.255.255
    next
    edit "Partner_Net"
        set subnet 45.12.34.0/24
    next
    edit "LAN"
        set subnet 10.20.30.0 255.255.255.0
    next
end
config system admin
    edit "alice"
        set email-to "alice@acme-corp.com"
        set password ENC secret123
    next
end
config vpn ipsec phase1-interface
    edit "Branch1"
        set remote-gw 52.10.20.30
        set psksecret ENC MySecretPsk
        set comments "connects to vpn.acme-corp.com"
    next
end
"""
    pa_cfg = """<config version="11.1.0">
  <devices><entry name="localhost.localdomain"><vsys><entry name="vsys1">
    <address>
      <entry name="Web1"><ip-netmask>52.10.20.31/32</ip-netmask></entry>
      <entry name="Fqdn1"><fqdn>app.acme-corp.com</fqdn></entry>
      <entry name="Allowed1"><fqdn>updates.paloaltonetworks.com</fqdn></entry>
    </address>
    <mgt-config><users><entry name="ops"><phash>$1$abc$xyz</phash></entry></users></mgt-config>
  </entry></vsys></entry></devices>
</config>
"""
    asa_cfg = """ASA Version 9.16(4)
hostname prod-asa-01
domain-name corp.acme-corp.com
enable password SuperSecret! encrypted
username alice password UserPass! privilege 15
! branch remark
interface GigabitEthernet0/0
 nameif outside
 ip address 52.10.20.40 255.255.255.248
object network Web_VIP
 host 45.12.34.50
"""
    opts = sanitizer_mod.SanitizeOptions(mode="full_anonymize", shift_private_ips=True, custom_keywords=("acme-corp",))
    assert sanitizer_mod._sanitize_native is not None

    native_fg = sanitizer_mod.sanitize_config(fg_cfg, options=opts, vendor="fortigate")
    native_pa = sanitizer_mod.sanitize_config(pa_cfg, options=opts, vendor="palo_alto")
    native_asa = sanitizer_mod.sanitize_config(asa_cfg, options=opts, vendor="cisco_asa")

    monkeypatch.setattr(sanitizer_mod, "_sanitize_native", None)
    monkeypatch.setattr(sanitize_mod, "_sanitize_native", None)

    py_fg = sanitizer_mod.sanitize_config(fg_cfg, options=opts, vendor="fortigate")
    py_pa = sanitizer_mod.sanitize_config(pa_cfg, options=opts, vendor="palo_alto")
    py_asa = sanitizer_mod.sanitize_config(asa_cfg, options=opts, vendor="cisco_asa")

    for native_res, py_res in ((native_fg, py_fg), (native_pa, py_pa), (native_asa, py_asa)):
        assert native_res.sanitized_text == py_res.sanitized_text
        assert native_res.counts == py_res.counts
        assert native_res.mapping == py_res.mapping
