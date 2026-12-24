import csv
import json

from fwmigrate.vendors.juniper_srx.source_analysis import extract_juniper_source
from fwmigrate.vendors.juniper_srx.resolver import JuniperReferenceResolver

from scripts.audits.audit_juniper_coverage import audit_source, write_audit


def test_coverage_audit_accounts_typed_source_only_and_unresolved_without_values(tmp_path):
    source = "\n".join((
        "set security address-book global address web 192.0.2.5/32",
        "set security policies from-zone trust to-zone untrust policy p1 match source-address missing-host",
        "set security policies from-zone trust to-zone untrust policy p1 then permit",
        "set security flow tcp-session no-syn-check",
    ))

    rows, summary = audit_source(source, source_version="25.2R1", platform="SRX345",
                                collection_completeness="partial")

    assert summary["source_version"] == "25.2R1"
    assert summary["platform"] == "SRX345"
    assert summary["collection_completeness"] == "partial"
    assert summary["original_command_count"] == len(source.splitlines())
    assert summary["unresolved_reference_count"] >= 1
    assert "TYPED" in summary["classification_counts"]
    assert "SOURCE_ONLY" in summary["classification_counts"]
    assert all("192.0.2.5" not in str(row) and "missing-host" not in str(row) for row in rows)

    csv_path, json_path = tmp_path / "coverage.csv", tmp_path / "summary.json"
    write_audit(rows, summary, csv_path, json_path)
    assert len(list(csv.DictReader(csv_path.open(encoding="utf-8")))) == len(rows)
    assert json.loads(json_path.read_text(encoding="utf-8")) == summary


def test_juniper_audit_does_not_mutate_extracted_source_or_claim_raw_extra_coverage():
    source = "set system host-name audit-srx\nset security flow tcp-session no-syn-check\n"
    before = extract_juniper_source(source)
    _, summary = audit_source(source)
    after = extract_juniper_source(source)

    assert before.config.model_dump(mode="json") == after.config.model_dump(mode="json")
    assert summary["classification_counts"]["TYPED_WITH_RAW_EXTRA"] == 0
    assert "requires reliable field-to-command evidence" in summary["coverage_classification_note"]


def test_unknown_legacy_and_dynamic_application_names_remain_unresolved():
    analysis = extract_juniper_source("\n".join((
        "set security policies from-zone trust to-zone untrust policy p match application junos-rdp",
        "set security policies from-zone trust to-zone untrust policy p match application junos:HTTPS",
    )))
    resolver = JuniperReferenceResolver(analysis.config.get_context())

    assert resolver.resolve_application("junos-rdp") == (False, False, None)
    assert resolver.resolve_application("junos:HTTPS") == (False, False, None)
    assert resolver.is_unverified_application("junos-rdp")
    assert resolver.is_unverified_application("junos:HTTPS")
    assert any(item.result == "UNRESOLVED" and item.reference in {"junos-rdp", "junos:HTTPS"}
               for item in analysis.derived.dependencies)
    _, summary = audit_source("set system host-name srx\n")
    assert summary["application_catalog"]["complete"] is False
    assert "junos-rdp" in summary["application_catalog"]["unverified_examples"]

"""Tests for Juniper SRX VPN Inspector, Security Audit, PM Checklist, and Where-Used alignment."""

from fwmigrate.analysis.maintenance.checklist import evaluate_juniper_pm_checklist
from fwmigrate.source_reporting.pm_excel import export_pm_checklist_excel
from fwmigrate.vendors.juniper_srx.security_audit import build_juniper_security_audit
from fwmigrate.vendors.juniper_srx.source_report import JuniperSRXSourceReporter
from fwmigrate.vendors.juniper_srx.vpn_inspector import build_juniper_vpn_inspector
from fwmigrate.vendors.juniper_srx.where_used import search_juniper_where_used
from fwmigrate.web import create_app


_SAMPLE_SRX = """
set system host-name SRX-TEST
set groups node0 system host-name srx-0
set groups node1 system host-name srx-1
set interfaces ge-0/0/0 unit 0 family inet address 8.8.8.10/24
set interfaces st0 unit 0 family inet
set security zones security-zone untrust interfaces ge-0/0/0.0
set security zones security-zone untrust host-inbound-traffic system-services ssh
set security zones security-zone untrust host-inbound-traffic system-services http
set security zones security-zone vpn-zone interfaces st0.0
set security ike proposal ike-prop authentication-method pre-shared-keys
set security ike proposal ike-prop dh-group group2
set security ike proposal ike-prop authentication-algorithm sha1
set security ike proposal ike-prop encryption-algorithm 3des-cbc
set security ike policy ike-pol mode main
set security ike policy ike-pol proposals ike-prop
set security ike gateway gw1 ike-policy ike-pol
set security ike gateway gw1 address 198.51.100.2
set security ike gateway gw1 external-interface ge-0/0/0.0
set security ipsec proposal ipsec-prop protocol esp
set security ipsec proposal ipsec-prop authentication-algorithm hmac-sha1-96
set security ipsec proposal ipsec-prop encryption-algorithm 3des-cbc
set security ipsec policy ipsec-pol proposals ipsec-prop
set security ipsec vpn site-vpn bind-interface st0.0
set security ipsec vpn site-vpn ike gateway gw1
set security ipsec vpn site-vpn ipsec-policy ipsec-pol
set security nat destination pool web-pool routing-instance default
set security nat destination pool web-pool address 10.10.10.50/32
set security address-book global address unused-host 10.99.99.99/32
set security policies from-zone untrust to-zone vpn-zone policy allow-all match source-address any
set security policies from-zone untrust to-zone vpn-zone policy allow-all match destination-address any
set security policies from-zone untrust to-zone vpn-zone policy allow-all match application any
set security policies from-zone untrust to-zone vpn-zone policy allow-all then permit
set routing-options static route 0.0.0.0/0 next-hop 8.8.8.1
set routing-options static route 10.20.0.0/16 next-hop st0.0
"""


def test_juniper_vpn_inspector_and_preview_section():
    reporter = JuniperSRXSourceReporter()
    res = reporter.analyze_source(_SAMPLE_SRX)
    rows = build_juniper_vpn_inspector(res.config, res.derived)
    assert len(rows) == 1
    vpn = rows[0]
    assert vpn["name"] == "site-vpn"
    assert vpn["health"] == "Attention"
    assert vpn["tunnel_interface"] == "st0.0"
    assert vpn["zones"] == ["vpn-zone"]
    assert vpn["route_count"] == 1
    assert vpn["policy_count"] == 1
    assert vpn["finding_count"] >= 3  # weak crypto + missing DPD + missing PFS

    preview = reporter.build_preview(res)
    assert len(preview["sections"]["vpn_inspector"]) == 1


def test_juniper_security_audit_exposure_posture_and_hygiene():
    res = JuniperSRXSourceReporter().analyze_source(_SAMPLE_SRX)
    audit = build_juniper_security_audit(res.config, res.derived)
    assert audit["vendor"] == "juniper_srx"
    assert len(audit["exposure"]) == 1
    assert audit["exposure"][0]["interface"] == "ge-0/0/0.0"
    assert audit["exposure"][0]["severity"] == "critical"
    assert audit["posture"]["internet"] == "Connected (Direct Public IP)"
    assert audit["hygiene"]["counts"]["broad"] == 1
    assert audit["hygiene"]["counts"]["unused"] >= 1
    assert audit["quick_audit"]["high_count"] >= 1


def test_juniper_pm_checklist_and_excel_export():
    res = JuniperSRXSourceReporter().analyze_source(_SAMPLE_SRX)
    pm = evaluate_juniper_pm_checklist(res.config, res.derived)
    assert pm["vendor"] == "juniper_srx"
    assert pm["hostname"] == "SRX-TEST"
    assert len(pm["rows"]) >= 8
    xlsx = export_pm_checklist_excel(pm)
    assert xlsx[:2] == b"PK"


def test_juniper_where_used_matches_interfaces_nat_pools_and_vpn():
    res = JuniperSRXSourceReporter().analyze_source(_SAMPLE_SRX)
    by_ip = search_juniper_where_used(res, "8.8.8.10")
    assert any(r["kind"] == "Interface Unit" and r["name"] == "ge-0/0/0.0" for r in by_ip["categories"][0]["rows"])

    by_pool = search_juniper_where_used(res, "web-pool")
    assert any(r["kind"] == "Destination NAT Pool" and r["name"] == "web-pool" for r in by_pool["categories"][0]["rows"])

    by_vpn = search_juniper_where_used(res, "site-vpn")
    assert any(r["kind"] == "IPSec VPN" and r["name"] == "site-vpn" for r in by_vpn["categories"][0]["rows"])


def test_diagnostics_routes_accept_juniper_srx():
    app = create_app()
    client = app.test_client()

    payload = {"source_vendor": "juniper_srx", "source": {"vendor": "juniper_srx", "source_text": _SAMPLE_SRX}}
    audit_resp = client.post("/api/source/audit", json=payload)
    assert audit_resp.status_code == 200
    assert audit_resp.get_json()["success"] is True

    pm_resp = client.post("/api/source/pm-lookup", json=payload)
    assert pm_resp.status_code == 200
    assert pm_resp.get_json()["vendor"] == "juniper_srx"

    export_resp = client.post("/api/source/pm-lookup/export", json=payload)
    assert export_resp.status_code == 200
    assert export_resp.data[:2] == b"PK"
