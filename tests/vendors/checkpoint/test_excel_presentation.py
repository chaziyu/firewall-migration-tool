"""Regression tests for readable Check Point Excel and NAT preview presentation."""

from __future__ import annotations

import io
import json

from openpyxl import load_workbook
from openpyxl.utils import get_column_letter

from fwmigrate.vendors.checkpoint.source_report import CheckPointSourceReporter
from fwmigrate.vendors.checkpoint.web_report import build_checkpoint_preview


def _synthetic_bundle() -> str:
    return json.dumps({
        "format": "checkpoint-export-v1",
        "responses": [
            {
                "command": "show-domains",
                "data": {"objects": [
                    {"uid": "41e821a0-3720-11e3-aa6e-0800200c9fde", "name": "SMC User", "type": "domain"},
                ]},
            },
            {
                "command": "show-hosts",
                "domain": "SMC User",
                "domain_uid": "41e821a0-3720-11e3-aa6e-0800200c9fde",
                "data": {"objects": [
                    {"uid": "11111111-1111-1111-1111-111111111111", "name": "App_Host", "type": "host", "ipv4-address": "192.0.2.10"},
                    {"uid": "22222222-2222-2222-2222-222222222222", "name": "NAT_Host", "type": "host", "ipv4-address": "198.51.100.10"},
                ]},
            },
            {
                "command": "show-groups",
                "domain": "SMC User",
                "domain_uid": "41e821a0-3720-11e3-aa6e-0800200c9fde",
                "data": {"objects": [
                    {
                        "uid": "33333333-3333-3333-3333-333333333333",
                        "name": "App_Group",
                        "type": "group",
                        "members": [{"uid": "11111111-1111-1111-1111-111111111111", "name": "App_Host", "type": "host"}],
                    },
                ]},
            },
            {
                "command": "show-access-rulebase",
                "domain": "SMC User",
                "domain_uid": "41e821a0-3720-11e3-aa6e-0800200c9fde",
                "package": "Main_Pkg",
                "package_uid": "44444444-4444-4444-4444-444444444444",
                "layer": "Network",
                "layer_uid": "55555555-5555-5555-5555-555555555555",
                "data": {
                    "uid": "55555555-5555-5555-5555-555555555555",
                    "name": "Network",
                    "rulebase": [{
                        "uid": "66666666-6666-6666-6666-666666666666",
                        "name": "Allow App",
                        "type": "access-rule",
                        "rule-number": 1,
                        "enabled": True,
                        "source": [{"uid": "33333333-3333-3333-3333-333333333333", "name": "App_Group", "type": "group"}],
                        "destination": [{"uid": "97aeb369-9aea-11d5-bd16-0090272ccb30", "name": "Any", "type": "CpmiAnyObject"}],
                        "service": [{"uid": "97aeb369-9aea-11d5-bd16-0090272ccb30", "name": "Any", "type": "CpmiAnyObject"}],
                        "action": {"uid": "6c488338-8eec-4103-ad21-cd461ac2c472", "name": "Accept", "type": "rulebase-action"},
                        "install-on": [{"uid": "6c488338-8eec-4103-ad21-cd461ac2c476", "name": "Policy Targets", "type": "unknown"}],
                    }],
                },
            },
            {
                "command": "show-nat-rulebase",
                "domain": "SMC User",
                "domain_uid": "41e821a0-3720-11e3-aa6e-0800200c9fde",
                "package": "Main_Pkg",
                "package_uid": "44444444-4444-4444-4444-444444444444",
                "data": {
                    "uid": "77777777-7777-7777-7777-777777777777",
                    "name": "NAT",
                    "rulebase": [{
                        "uid": "88888888-8888-8888-8888-888888888888",
                        "name": "Hide App",
                        "type": "nat-rule",
                        "rule-number": 1,
                        "enabled": True,
                        "method": "hide",
                        "original-source": [{"uid": "11111111-1111-1111-1111-111111111111", "name": "App_Host", "type": "host"}],
                        "original-destination": [{"uid": "97aeb369-9aea-11d5-bd16-0090272ccb30", "name": "Any", "type": "CpmiAnyObject"}],
                        "original-service": [{"uid": "97aeb369-9aea-11d5-bd16-0090272ccb30", "name": "Any", "type": "CpmiAnyObject"}],
                        "translated-source": [{"uid": "22222222-2222-2222-2222-222222222222", "name": "NAT_Host", "type": "host"}],
                        "translated-destination": [{"uid": "85c0f50f-6d8a-4528-88ab-5fb11d8fe16c", "name": "Original", "type": "Original"}],
                        "translated-service": [{"uid": "85c0f50f-6d8a-4528-88ab-5fb11d8fe16c", "name": "Original", "type": "Original"}],
                        "install-on": [{"uid": "6c488338-8eec-4103-ad21-cd461ac2c476", "name": "Policy Targets", "type": "unknown"}],
                    }],
                },
            },
        ],
    })


def _load_sheet(wb, name: str):
    ws = wb[name]
    rows = list(ws.iter_rows(values_only=True))
    h_idx = next(i for i, r in enumerate(rows) if sum(1 for c in r if c not in (None, "")) >= 3)
    return ws, rows[h_idx], rows[h_idx + 1 :]


def test_checkpoint_excel_renders_reference_names_and_hides_uid_columns():
    reporter = CheckPointSourceReporter()
    result = reporter.analyze_source(_synthetic_bundle())
    out = io.BytesIO()
    reporter.export_excel(result, out, source_name="synthetic.json")
    out.seek(0)
    wb = load_workbook(out)
    try:
        ws, headers, data = _load_sheet(wb, "Access Rules")
        row = dict(zip(headers, data[0]))
        assert row["Source"] == "App_Group"
        assert row["Destination"] == "Any"
        assert row["Action"] == "Accept"
        assert row["Install On"] == "Policy Targets"
        assert row["UID"] == "66666666-6666-6666-6666-666666666666"
        for hidden_col in ("UID", "Domain UID", "Package UID", "Layer UID", "Source Explicit Fields", "Additional Settings"):
            if hidden_col == "Additional Settings" and hidden_col not in headers:
                continue  # No additional settings were reported.
            col_letter = get_column_letter(headers.index(hidden_col) + 1)
            assert ws.column_dimensions[col_letter].hidden is True

        _, headers, data = _load_sheet(wb, "Address Groups")
        row = dict(zip(headers, data[0]))
        assert row["Members"] == "App_Host"

        _, headers, data = _load_sheet(wb, "NAT Rules")
        row = dict(zip(headers, data[0]))
        assert row["Original Source"] == "App_Host"
        assert row["Translated Source"] == "NAT_Host"
        assert row["Translated Destination"] == "Original"

        _, headers, data = _load_sheet(wb, "NAT Migration Views")
        row = dict(zip(headers, data[0]))
        assert row["Resolved Source"] == "App_Host"
        assert row["Resolved Translation"] == "NAT_Host"
        assert row["Domain"] == "SMC User"

        _, headers, data = _load_sheet(wb, "Policy Traversal")
        row = dict(zip(headers, data[0]))
        assert row["Domain"] == "SMC User"
        assert row["Install On"] == "Policy Targets"
    finally:
        wb.close()


def test_checkpoint_web_nat_preview_uses_reference_names_and_domain_name():
    reporter = CheckPointSourceReporter()
    result = reporter.analyze_source(_synthetic_bundle())
    nat_rows = build_checkpoint_preview(result, detail_section="nat")["rows"]
    assert len(nat_rows) == 1
    assert nat_rows[0]["original_source"] == ["App_Host"]
    assert nat_rows[0]["translated_source"] == ["NAT_Host"]
    assert nat_rows[0]["translated_destination"] == ["Original"]
    assert nat_rows[0]["domain"] == "SMC User"


def test_checkpoint_duplicate_scoping_and_excel_warning_links():
    bundle = json.dumps({
        "format": "checkpoint-export-v1",
        "collection_completeness": {
            "show-access-rulebase": {
                "command": "show-access-rulebase",
                "status": "NOT_ATTEMPTED",
                "complete": False,
                "error_code": "BACKUP_SEMANTICS_UNVERIFIED",
                "error_message": "Reconstructed from native backup CPM database; published/installed semantics are unverified.",
            },
        },
        "responses": [
            {
                "command": "show-domains",
                "data": {"objects": [
                    {"uid": "dom-1", "name": "SMC User", "type": "domain"},
                    {"uid": "dom-2", "name": "Global", "type": "domain"},
                ]},
            },
            {
                "command": "show-access-rulebase",
                "domain": "SMC User",
                "domain_uid": "dom-1",
                "package": "Pkg_A",
                "package_uid": "pkg-a",
                "layer": "Layer_A",
                "layer_uid": "lyr-a",
                "data": {
                    "uid": "lyr-a",
                    "name": "Layer_A",
                    "rulebase": [
                        {"uid": "sec-a", "name": "Shared Section", "type": "access-section"},
                        {"uid": "rule-a1", "name": "Cleanup rule", "type": "access-rule", "rule-number": 1},
                        {"uid": "rule-a2", "name": "Dup In Layer", "type": "access-rule", "rule-number": 2},
                        {"uid": "rule-a3", "name": "Dup In Layer", "type": "access-rule", "rule-number": 3},
                    ],
                },
            },
            {
                "command": "show-access-rulebase",
                "domain": "SMC User",
                "domain_uid": "dom-1",
                "package": "Pkg_B",
                "package_uid": "pkg-b",
                "layer": "Layer_B",
                "layer_uid": "lyr-b",
                "data": {
                    "uid": "lyr-b",
                    "name": "Layer_B",
                    "rulebase": [
                        {"uid": "sec-b", "name": "Shared Section", "type": "access-section"},
                        {"uid": "rule-b1", "name": "Cleanup rule", "type": "access-rule", "rule-number": 1},
                    ],
                },
            },
            {
                "command": "show-nat-rulebase",
                "domain": "SMC User",
                "domain_uid": "dom-1",
                "package": "Pkg_A",
                "package_uid": "pkg-a",
                "data": {
                    "uid": "nat-pkg-a",
                    "name": "NAT",
                    "rulebase": [
                        {"uid": "auto-nat-sec", "name": "Automatic Generated Rules : Machine Static NAT", "type": "nat-section"},
                    ],
                },
            },
            {
                "command": "show-nat-rulebase",
                "domain": "SMC User",
                "domain_uid": "dom-1",
                "package": "Pkg_B",
                "package_uid": "pkg-b",
                "data": {
                    "uid": "nat-pkg-b",
                    "name": "NAT",
                    "rulebase": [
                        {"uid": "auto-nat-sec", "name": "Automatic Generated Rules : Machine Static NAT", "type": "nat-section"},
                    ],
                },
            },
        ],
    })
    reporter = CheckPointSourceReporter()
    result = reporter.analyze_source(bundle)

    duplicates = [i for i in result.validation.issues if i.category == "duplicate"]
    assert [(i.code, i.object_name) for i in duplicates] == [("duplicate_name", "Dup In Layer")]

    out = io.BytesIO()
    reporter.export_excel(result, out, source_name="synthetic.json")
    out.seek(0)
    wb = load_workbook(out)
    try:
        summary = wb["Summary"]
        warnings_link = None
        for row in summary.iter_rows(min_row=1, max_col=4):
            if row[0].value == "Validation" and row[1].value == "Warnings":
                warnings_link = row[3].hyperlink.target if row[3].hyperlink else None
                break
        assert warnings_link == "#'Config Findings'!A1"

        ws = wb["Config Findings"]
        header_row = next(r for r in ws.iter_rows(min_row=1, max_row=5) if r[0].value == "Severity")
        headers = [c.value for c in header_row]
        assert "Command" in headers
        sheet_col = headers.index("Source Sheet") + 1
        cmd_col = headers.index("Command") + 1
        code_col = headers.index("Code") + 1

        links_by_code = {}
        for row in ws.iter_rows(min_row=header_row[0].row + 1):
            code = row[code_col - 1].value
            link_cell = row[sheet_col - 1]
            links_by_code.setdefault(code, []).append((
                link_cell.value,
                link_cell.hyperlink.target if link_cell.hyperlink else None,
                row[cmd_col - 1].value,
            ))

        assert ("Access Rules", "#'Access Rules'!A1", "show-access-rulebase") in links_by_code["duplicate_name"]
        assert ("Scope", "#'Scope'!A1", None) in links_by_code["scope_ambiguous"]
        assert any(target == "#'Collection Coverage'!A1" and cmd == "show-access-rulebase"
                   for _, target, cmd in links_by_code["collection_incomplete"])
    finally:
        wb.close()


def test_review_links_use_existing_sheets_only(monkeypatch):
    from fwmigrate.source_reporting.fast_xlsx import FastStreamWorkbook
    from fwmigrate.vendors.checkpoint.export import excel

    from types import SimpleNamespace
    issue = SimpleNamespace(severity="warning", category="reference", code="missing", domain=None, scope=None,
                            object_type=None, object_name=None, object_uid=None, field=None,
                            command=None, message="Unresolved", reference=None)
    analysis = SimpleNamespace(config=SimpleNamespace(**{field: [] for field in excel.SOURCE_SHEETS.values()}),
                               validation=SimpleNamespace(issues=[issue]))
    workbook = FastStreamWorkbook()
    review = workbook.create_sheet("Config Findings")
    monkeypatch.setattr(excel, "_issue_target_sheet", lambda *_: "NAT Rules")
    rows = excel._issue_rows(analysis, review)
    assert rows
    assert all(row[-1] == "NAT Rules" for row in rows)
    workbook.create_sheet("NAT Rules")
    assert all(row[-1].hyperlink.target == "#'NAT Rules'!A1" for row in excel._issue_rows(analysis, review))
    workbook.close()
