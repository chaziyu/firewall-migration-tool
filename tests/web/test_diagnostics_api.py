"""HTTP contract and access-boundary tests for PM lookup, security audit, and where-used endpoints."""

from __future__ import annotations

import io
import json

from openpyxl import load_workbook

from fwmigrate.web import create_app
from tests.support.analysis import (
    FG_PM_PASS_CONF,
    FG_WHERE_USED_SAMPLE,
    PA_PM_PASS_XML,
    PA_WHERE_USED_SAMPLE,
)


def test_pm_checklist_routes_and_excel_export():
    client = create_app({"TESTING": True, "WEB_MODE": "public"}).test_client()
    fg_payload = {
        "source_vendor": "fortigate",
        "source": {"vendor": "fortigate", "source_text": FG_PM_PASS_CONF, "source_name": "fg.conf"},
    }
    pa_payload = {
        "source_vendor": "palo_alto",
        "source": {"vendor": "palo_alto", "source_text": PA_PM_PASS_XML, "source_name": "pa.xml"},
    }

    fg_resp = client.post("/api/source/pm-lookup", json=fg_payload)
    assert fg_resp.status_code == 200
    fg_data = fg_resp.get_json()
    assert fg_data["success"] is True
    assert fg_data["summary"]["total"] == 15

    pa_resp = client.post("/api/source/pm-lookup", json=pa_payload)
    assert pa_resp.status_code == 200
    assert pa_resp.get_json()["summary"]["total"] == 10

    bad_resp = client.post(
        "/api/source/pm-lookup",
        json={"source_vendor": "checkpoint", "source": {"vendor": "checkpoint", "source_text": ""}},
    )
    assert bad_resp.status_code == 400

    export_resp = client.post("/api/source/pm-lookup/export", json=fg_payload)
    assert export_resp.status_code == 200
    assert "spreadsheetml" in export_resp.headers.get("Content-Type", "")
    assert "fortigate_pm_lookup.xlsx" in export_resp.headers.get("Content-Disposition", "")

    wb = load_workbook(io.BytesIO(export_resp.data))
    assert wb.sheetnames == ["PM Lookup"]
    ws = wb["PM Lookup"]
    assert ws["A5"].value == "No."
    assert ws["F5"].value == "Recommendation / Follow-up"
    assert ws["A6"].value == "1.1"
    assert ws["C20"].value == "Backup Configurations"


def test_diagnostics_endpoints_enforce_security_boundaries_and_csp():
    audit_source = """config system interface
    edit "wan1"
        set vdom "root"
        set ip 1.1.1.2 255.255.255.0
        set allowaccess https ssh
    next
end
"""
    public_client = create_app({"TESTING": True, "WEB_MODE": "public"}).test_client()
    payload = {
        "source_vendor": "fortigate",
        "source": {"vendor": "fortigate", "source_text": audit_source, "source_name": "edge.conf"},
    }

    audit_resp = public_client.post("/api/source/audit", json=payload)
    assert audit_resp.status_code == 200
    assert audit_resp.get_json()["success"] is True
    assert (
        public_client.post(
            "/api/source/audit",
            json={"source_vendor": "checkpoint", "source": {"vendor": "checkpoint", "source_text": ""}},
        ).status_code
        == 400
    )

    # Live exposure probe fails closed in public mode, non-loopback local mode, and passes with local loopback.
    assert public_client.post("/api/source/exposure-probe", json=payload).status_code == 403

    local_client = create_app(
        {
            "TESTING": True,
            "WEB_MODE": "local",
            "EXPOSURE_PROBE_CONNECT_FN": lambda _addr, _timeout: (_ for _ in ()).throw(ConnectionRefusedError()),
        }
    ).test_client()
    assert (
        local_client.post(
            "/api/source/exposure-probe",
            json=payload,
            environ_overrides={"REMOTE_ADDR": "192.0.2.50"},
        ).status_code
        == 403
    )
    probe_resp = local_client.post("/api/source/exposure-probe", json=payload)
    assert probe_resp.status_code == 200
    probe_data = probe_resp.get_json()
    assert probe_data["total"] >= 2
    assert probe_data["open_count"] == 0


def test_where_used_http_endpoints_and_secret_redaction():
    client = create_app({"TESTING": True}).test_client()

    fg_resp = client.post(
        "/api/fg/where-used",
        json={"source": {"vendor": "fortigate", "source_text": FG_WHERE_USED_SAMPLE}, "query": "10.10.1.5"},
    )
    assert fg_resp.status_code == 200
    fg_body = fg_resp.get_json()
    assert fg_body["success"] is True
    assert fg_body["vendor"] == "fortigate"
    assert fg_body["total_matches"] >= 4
    assert "SUPER_SECRET_FG_PSK" not in json.dumps(fg_body)

    pa_resp = client.post(
        "/api/pa/where-used",
        json={"source": {"vendor": "palo_alto", "source_text": PA_WHERE_USED_SAMPLE}, "query": "10.10.1.55"},
    )
    assert pa_resp.status_code == 200
    pa_body = pa_resp.get_json()
    assert pa_body["success"] is True
    assert pa_body["vendor"] == "palo_alto"
    assert "PA_RANGE" in pa_body["resolved_objects"]
    assert "PA_SECRET_ONE" not in json.dumps(pa_body)

    bad = client.post(
        "/api/source/where-used",
        json={
            "source_vendor": "fortigate",
            "source": {"vendor": "fortigate", "source_text": FG_WHERE_USED_SAMPLE},
            "query": "   ",
        },
    )
    assert bad.status_code == 400


def test_overview_is_independent_of_full_audit_and_matches_audit_results(monkeypatch):
    from fwmigrate.vendors.fortigate import security_audit

    app = create_app({"TESTING": True, "WEB_MODE": "public"})
    client = app.test_client()
    payload = {
        "source_vendor": "fortigate",
        "source": {"vendor": "fortigate", "source_text": FG_PM_PASS_CONF, "source_name": "fg.conf"},
    }
    original = security_audit.inspect_fortigate_certificates

    def forbidden(*args, **kwargs):
        raise AssertionError("Overview must not run certificate inspection or hygiene")

    with monkeypatch.context() as m:
        m.setattr(security_audit, "inspect_fortigate_certificates", forbidden)
        m.setattr(security_audit, "analyze_fortigate_hygiene", forbidden)
        m.setattr(security_audit, "run_fortigate_quick_audit", forbidden)
        overview = client.post("/api/source/overview", json=payload)
    assert security_audit.inspect_fortigate_certificates is original
    assert overview.status_code == 200
    result = overview.get_json()
    assert result["success"] is True
    assert set(result) == {"success", "vendor", "source_digest", "evidence_id", "exposure", "posture"}
    audit = client.post("/api/source/audit", json=payload)
    assert audit.status_code == 200
    assert result["exposure"] == audit.get_json()["exposure"]
    assert result["posture"] == audit.get_json()["posture"]
    assert client.post("/api/source/exposure-probe", json=payload).status_code == 403


def test_overview_pan_os_and_unsupported_vendor():
    client = create_app({"TESTING": True, "WEB_MODE": "public"}).test_client()
    payload = {"source_vendor": "palo_alto",
               "source": {"vendor": "palo_alto", "source_text": PA_PM_PASS_XML, "source_name": "pa.xml"}}
    overview = client.post("/api/source/overview", json=payload)
    assert overview.status_code == 200
    audit = client.post("/api/source/audit", json=payload)
    assert audit.status_code == 200
    assert overview.get_json()["exposure"] == audit.get_json()["exposure"]
    assert overview.get_json()["posture"] == audit.get_json()["posture"]
    assert client.post("/api/source/overview", json={"source_vendor": "checkpoint"}).status_code == 400
