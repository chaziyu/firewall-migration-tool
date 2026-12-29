from __future__ import annotations

import io
import pytest

from fwmigrate.source_reporting.options import ExcelExportProfile
from fwmigrate.sanitization.config_anonymizer import (
    SanitizeOptions,
    detect_config_vendor,
    normalize_sanitizer_vendor,
    sanitize_config,
)
from fwmigrate.vendors.cisco_asa.sanitizer import sanitize_cisco_asa_source
from fwmigrate.vendors.cisco_asa.source_report import CiscoASASourceReporter
from fwmigrate.web import create_app

_SAMPLE_ASA_SECRET = """\
ASA Version 9.16(4)
hostname acme-asa-fw01
domain-name corp.acme.internal
enable password SuperSecretEnable! encrypted
username netops password MyUserPass123 privilege 15
! Branch office remark
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 203.0.113.10 255.255.255.248
 description Acme WAN Link
!
object network ACME_WEB
 host 198.51.100.25
!
access-list OUTSIDE_IN remark Allow Acme Web
access-list OUTSIDE_IN extended permit tcp any object ACME_WEB eq https
!
snmp-server community AcmeSnmpSecret ro
ntp authentication-key 1 md5 NtpSecret99
crypto ikev1 enable outside
tunnel-group 198.51.100.50 type ipsec-l2l
tunnel-group 198.51.100.50 ipsec-attributes
 ikev1 pre-shared-key PskSecretValue!
!
crypto ca certificate chain TP-ACME
 certificate ca 0123456789ABCDEF
  3082035B 30820243 A0030201 02021001
  quit
!
Cryptochecksum:deadbeefcafebabe1234567890abcdef
"""


def test_asa_sanitizer_secrets_only_and_full_anonymize():
    assert normalize_sanitizer_vendor("cisco_asa") == "cisco_asa"
    assert normalize_sanitizer_vendor("asa") == "cisco_asa"
    assert detect_config_vendor(_SAMPLE_ASA_SECRET, "asa.cfg") == "cisco_asa"

    res1 = sanitize_config(
        _SAMPLE_ASA_SECRET,
        SanitizeOptions(mode="secrets_only"),
        filename="asa.cfg",
        vendor="cisco_asa",
    )
    assert res1.vendor == "cisco_asa"
    assert res1.parser_valid is True
    assert "SuperSecretEnable!" not in res1.sanitized_text
    assert "MyUserPass123" not in res1.sanitized_text
    assert "AcmeSnmpSecret" not in res1.sanitized_text
    assert "NtpSecret99" not in res1.sanitized_text
    assert "PskSecretValue!" not in res1.sanitized_text
    assert "deadbeefcafebabe1234567890abcdef" not in res1.sanitized_text
    assert "[REDACTED_CERTIFICATE_BLOCK]" in res1.sanitized_text
    assert "acme-asa-fw01" in res1.sanitized_text  # kept in secrets_only
    assert res1.counts["secrets"] >= 6
    assert res1.counts["certificates"] == 1

    res2 = sanitize_config(
        _SAMPLE_ASA_SECRET,
        SanitizeOptions(
            mode="full_anonymize",
            shift_private_ips=True,
            mask_comments=True,
            custom_keywords=("Acme",),
        ),
        filename="asa.cfg",
        vendor="cisco_asa",
    )
    assert res2.parser_valid is True
    assert "acme-asa-fw01" not in res2.sanitized_text
    assert "FW-SANITIZED-01" in res2.sanitized_text
    assert "corp.acme.internal" not in res2.sanitized_text
    assert "netops" not in res2.sanitized_text
    assert "255.255.255.248" in res2.sanitized_text  # netmask preserved
    assert "[COMMENT_REDACTED]" in res2.sanitized_text
    assert res2.counts["comments"] >= 3
    assert res2.counts["keywords"] >= 1


def test_asa_sanitizer_web_endpoint():
    app = create_app({"TESTING": True})
    client = app.test_client()

    resp = client.post(
        "/api/source/sanitize",
        json={
            "source_vendor": "cisco_asa",
            "source": {"vendor": "cisco_asa", "source_text": _SAMPLE_ASA_SECRET, "source_name": "asa.cfg"},
            "mode": "secrets_only",
        },
    )
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["success"] is True
    assert data["vendor"] == "cisco_asa"
    assert data["output_filename"] == "asa_sanitized.cfg"
    assert "SuperSecretEnable!" not in data["sanitized_text"]


def test_asa_deferred_preview_and_fast_excel():
    reporter = CiscoASASourceReporter()
    analysis = reporter.analyze_source(_SAMPLE_ASA_SECRET)

    deferred = reporter.build_preview(analysis, defer_details=True)
    assert deferred["summary"]["address_inventory"]["completeness"] == "deferred"
    assert deferred["sections"]["addresses"] == []
    assert deferred["inventory"] == []

    addr_sec = reporter.build_preview(analysis, detail_section="addresses")
    assert len(addr_sec["rows"]) == 1
    assert addr_sec["rows"][0]["name"] == "ACME_WEB"

    inv_sec = reporter.build_preview(analysis, detail_section="source_inventory")
    assert len(inv_sec["rows"]) > 0

    buf = io.BytesIO()
    reporter.export_excel(analysis, buf, profile=ExcelExportProfile.FAST, source_name="asa.cfg")
    assert buf.getvalue()[:2] == b"PK"

    app = create_app({"TESTING": True})
    client = app.test_client()
    r_prev = client.post(
        "/api/preview",
        data={
            "source_vendor": "cisco_asa",
            "defer_details": "true",
            "file": (io.BytesIO(_SAMPLE_ASA_SECRET.encode("utf-8")), "asa.cfg"),
        },
        content_type="multipart/form-data",
    )
    assert r_prev.status_code == 200
    prev_json = r_prev.get_json()
    assert prev_json["deferred_sections"]["addresses"] == 1
    assert prev_json["deferred_sections"]["source_inventory"] > 0

    r_sec = client.post(
        "/api/preview/section",
        json={
            "source_vendor": "cisco_asa",
            "source_digest": prev_json["source_digest"],
            "section": "addresses",
        },
    )
    assert r_sec.status_code == 200
    assert len(r_sec.get_json()["rows"]) == 1


def test_source_only_handlers_do_not_rescan_group_members():
    from fwmigrate.vendors.cisco_asa.evaluators.vpn_handlers.source_only import _parse_source_only_records

    class CountingLines(list):
        reads = 0

        def __getitem__(self, index):
            self.reads += 1
            return super().__getitem__(index)

    lines = CountingLines(["object-group network sample"] + [
        f" network-object host 192.0.2.{i}" for i in range(1, 201)
    ])
    assert _parse_source_only_records(object(), lines) == set()
    assert lines.reads <= len(lines)


@pytest.mark.parametrize(
    ("raw", "secret"),
    [
        ("username admin password MySecret123 encrypted", "MySecret123"),
        ("USERNAME\tadmin\tSECRET\t5\t$1$hash$val", "hash"),
        ("enable password 7 DEADBEEF", "DEADBEEF"),
        ("  key SuperSecretKey", "SuperSecretKey"),
        ('  ldap-login-password "quoted pass"', "quoted pass"),
        ("  bind-password 'single pass'", "single pass"),
        ("  password rawpass", "rawpass"),
        ("  passwd oldpass", "oldpass"),
        ("vpdn username u1 password vpdnsecret encrypted", "vpdnsecret"),
        ("  ikev1 pre-shared-key mypsk123", "mypsk123"),
        ("  ikev2 remote-authentication pre-shared-key hex 010203", "010203"),
        ("crypto map outside 10 set ikev2 local-authentication pre-shared-key 0 clearpsk", "clearpsk"),
        ("failover key 0 failoverpsk", "failoverpsk"),
        ("snmp-server community public123", "public123"),
        ("snmp-server host inside 10.0.0.1 community 0 trapcomm", "trapcomm"),
        ("snmp-server user u1 g1 v3 auth sha authpass priv aes 128 privpass", "authpass"),
        ("snmp-server user u1 g1 v3 auth sha authpass priv aes 128 privpass", "privpass"),
        ("ntp authentication-key 1 md5 ntpsecret", "ntpsecret"),
        ("  add-command show tech-support secret", "secret"),
        ("  config-url https://admin:urlpass@10.0.0.1/cfg", "urlpass"),
        ("  auto-import https://user:tok@example.com/cfg?token=abc", "tok"),
        ("  destination\taddress\thttp https://u:p@example.com/hook?key=xyz", "xyz"),
        ("hostname ASA\nusername a password MULTILINE_SEC\ninterface gi0/0\n", "MULTILINE_SEC"),
        ("hostname ASA\r\n  key\tCRLF_SECRET\r\n", "CRLF_SECRET"),
    ],
)
def test_asa_sanitizer_prefilter_redacts_all_patterns(raw: str, secret: str):
    sanitized = sanitize_cisco_asa_source(raw)
    assert secret not in sanitized
    assert "[REDACTED]" in sanitized


def test_wccp_password_is_redacted_in_source_evidence():
    for password in ("synthetic-test-value", "*" * 8, '"synthetic test value"'):
        raw = f"wccp web-cache redirect-list ACL group-list GROUP password {password}"
        sanitized = sanitize_cisco_asa_source(raw)
        assert password not in sanitized
        assert "[REDACTED]" in sanitized
        assert "redirect-list ACL group-list GROUP" in sanitized
        assert sanitize_cisco_asa_source(sanitized) == sanitized
