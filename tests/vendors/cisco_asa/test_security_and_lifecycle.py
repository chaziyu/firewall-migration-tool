"""Unit tests for Cisco ASA Phase 3: security audit, public exposure, and lifecycle card."""

from __future__ import annotations

from datetime import date

from fwmigrate.analysis.maintenance.lifecycle import evaluate_cisco_asa_lifecycle
from fwmigrate.source_reporting.lifecycle import (
    build_cisco_asa_lifecycle_card,
    build_cisco_asa_lifecycle_excel_rows,
)
from fwmigrate.vendors.cisco_asa.security_audit import (
    build_cisco_asa_security_audit,
    find_asa_exposure,
)
from fwmigrate.vendors.cisco_asa.source_report import CiscoASASourceReporter
from fwmigrate.web import create_app


SAMPLE_AUDIT_CONFIG = """\
ASA Version 9.12(4)30
hostname ASA-AUDIT
!
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 202.185.10.2 255.255.255.0
!
interface GigabitEthernet0/1
 nameif inside
 security-level 100
 ip address 10.10.0.1 255.255.255.0
!
object network WEB_SRV
 host 10.10.0.10
object network UNUSED_OBJ
 host 10.10.0.99
!
access-list OUTSIDE_IN extended permit ip any any
access-list INSIDE_IN extended permit ip any any inactive
!
nat (inside,outside) source static WEB_SRV 203.0.113.10
route outside 0.0.0.0 0.0.0.0 203.0.113.1 1
!
telnet 0.0.0.0 0.0.0.0 outside
http server enable
http 0.0.0.0 0.0.0.0 outside
ssh 198.51.100.0 255.255.255.0 outside
ssh version 1
snmp-server community public
logging enable
logging host inside 10.10.0.50
!
crypto ipsec ikev1 transform-set TSET_WEAK esp-3des esp-md5-hmac
crypto ikev1 policy 10
 authentication pre-share
 encryption des
 hash sha
 group 2
"""


def test_security_audit_and_exposure() -> None:
    reporter = CiscoASASourceReporter()
    analysis = reporter.analyze_source(SAMPLE_AUDIT_CONFIG)

    exposure = find_asa_exposure(analysis.config, analysis.derived)
    assert len(exposure) == 1
    assert exposure[0]["interface"] == "outside"
    assert exposure[0]["severity"] == "critical"
    assert exposure[0]["restricted"] is False
    assert set(exposure[0]["protocols"]) >= {"TELNET", "HTTPS", "SSH"}

    audit = build_cisco_asa_security_audit(analysis.config, analysis.derived)
    assert audit["vendor"] == "cisco_asa"
    assert "Connected" in audit["posture"]["internet"]
    assert "Syslog" in audit["posture"]["disk"]
    assert any(u["name"] == "UNUSED_OBJ" for u in audit["hygiene"]["unused_objects"])
    assert audit["hygiene"]["counts"]["broad"] == 1
    assert audit["hygiene"]["counts"]["disabled"] == 1

    categories = {f["category"] for f in audit["quick_audit"]["findings"]}
    assert "Overly Permissive ANY-ANY Permit Rules" in categories
    assert "Weak VPN Encryption / Hash (DES/3DES/MD5/SHA1)" in categories
    assert "Cleartext Telnet Management Enabled" in categories
    assert "Legacy SSHv1 Enabled" in categories
    assert "Unrestricted HTTP/ASDM Management Access" in categories
    assert "SNMPv1/v2c Community Configured" in categories


def test_cisco_asa_lifecycle_evaluation_and_card() -> None:
    eol = evaluate_cisco_asa_lifecycle("9.12(4)30", today=date(2026, 11, 24))
    assert eol["asa_branch"] == "9.12"
    assert eol["branch_status"] == "eos"
    assert eol["badge_variant"] == "deny"

    supported = evaluate_cisco_asa_lifecycle("9.20(4)", today=date(2026, 11, 24))
    assert supported["asa_branch"] == "9.20"
    assert supported["branch_status"] == "supported"
    assert supported["badge_variant"] == "allow"

    card = build_cisco_asa_lifecycle_card(eol)
    assert card["vendor"] == "cisco_asa"
    assert card["badge"]["text"] == "Branch EOL"
    assert {"Current ASA Software", "Hardware / Platform", "Latest Release in Branch",
            "Branch End of Life (EOL)", "Catalog Updated", "Data Freshness", "Last Successful Update"} <= {
                row["label"] for row in card["rows"]}

    excel_rows = build_cisco_asa_lifecycle_excel_rows(eol)
    assert any(label == "Current ASA Software" for label, _ in excel_rows)


def test_web_report_includes_lifecycle_and_audit_endpoint() -> None:
    reporter = CiscoASASourceReporter()
    analysis = reporter.analyze_source(SAMPLE_AUDIT_CONFIG)
    preview = reporter.build_preview(analysis)
    assert preview["summary"]["lifecycle"]["vendor"] == "cisco_asa"
    assert preview["summary"]["lifecycle"]["badge"]["text"] == "Branch EOL"

    app = create_app()
    client = app.test_client()
    resp = client.post(
        "/api/source/audit",
        json={
            "source_vendor": "cisco_asa",
            "source": {"vendor": "cisco_asa", "source_text": SAMPLE_AUDIT_CONFIG},
        },
    )
    assert resp.status_code == 200
    payload = resp.get_json()
    assert payload["success"] is True
    assert payload["vendor"] == "cisco_asa"
    assert len(payload["exposure"]) == 1
    assert payload["quick_audit"]["high_count"] >= 3
