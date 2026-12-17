from io import BytesIO
import json
from pathlib import Path

from openpyxl import load_workbook

from fwmigrate.vendors.juniper_srx.source_report import JuniperSRXSourceReporter


FIXTURE = Path("tests/fixtures/juniper_srx/coverage_smoke.set")


def _workbook_values(workbook):
    return "\n".join(str(cell) for sheet in workbook.worksheets for row in sheet.values for cell in row)


def test_juniper_web_deferred_details_and_fast_full_excel_share_source_evidence():
    reporter = JuniperSRXSourceReporter()
    analysis = reporter.analyze_source(FIXTURE.read_text(encoding="utf-8"))
    preview = reporter.build_preview(analysis)
    deferred = reporter.build_preview(analysis, defer_details=True)
    address_details = reporter.build_preview(analysis, detail_section="addresses")

    assert preview["sections"]["addresses"][0]["name"] == "web"
    assert deferred["deferred_sections"]["addresses"] == 1
    assert address_details["rows"][0]["prefix"] == "192.0.2.10/32"

    exported = {}
    for profile in ("fast", "full"):
        stream = BytesIO()
        reporter.export_excel(analysis, stream, profile=profile)
        workbook = load_workbook(BytesIO(stream.getvalue()), read_only=True, data_only=True)
        values = _workbook_values(workbook)
        assert "allow-web" in values
        assert "192.0.2.10/32" in values
        assert "web-app" in values
        assert "Extraction Coverage" in workbook.sheetnames if profile == "full" else "Extraction Coverage" not in workbook.sheetnames
        exported[profile] = workbook

    for sheet_name in ("Addresses", "Policy Details", "Application Settings"):
        assert sheet_name in exported["fast"].sheetnames
        assert sheet_name in exported["full"].sheetnames


def test_vpn_and_administration_secrets_stay_redacted_in_web_and_full_excel():
    reporter = JuniperSRXSourceReporter()
    source = FIXTURE.read_text(encoding="utf-8") + "\n".join((
        'set security ike policy ike1 pre-shared-key ascii-text "JUNIPER_TEST_PSK"',
        'set system login user admin authentication encrypted-password "$9$JUNIPER_TEST_PASSWORD"',
        'set system radius-server 192.0.2.200 secret "JUNIPER_TEST_RADIUS_SECRET"',
    )) + "\n"
    analysis = reporter.analyze_source(source)
    preview = reporter.build_preview(analysis)
    stream = BytesIO()
    reporter.export_excel(analysis, stream, profile="full")
    workbook = load_workbook(BytesIO(stream.getvalue()), read_only=True, data_only=True)
    output = json.dumps(preview) + "\n" + _workbook_values(workbook)

    for secret in ("JUNIPER_TEST_PSK", "JUNIPER_TEST_PASSWORD", "JUNIPER_TEST_RADIUS_SECRET"):
        assert secret not in output


def test_juniper_engineer_preview_keeps_native_scope_and_deferred_policy_parity():
    reporter = JuniperSRXSourceReporter()
    analysis = reporter.analyze_source(FIXTURE.read_text(encoding="utf-8"))
    sections = reporter.build_preview(analysis)["sections"]
    assert sections["policies"][0]["rule_order"] == 1
    assert reporter.build_preview(analysis, detail_section="policies")["rows"] == sections["policies"]
    assert "address_book" in sections["addresses"][0]
    assert "associated_interface" not in sections["addresses"][0]
    assert "applications" in sections["policies"][0]
    assert "log_session_close" in sections["policies"][0]
