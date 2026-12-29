from __future__ import annotations

import io

import openpyxl
import pytest

from fwmigrate.source_reporting.fast_xlsx import FastCell, FastStreamWorkbook


def _build_workbook(row_count: int) -> bytes:
    wb = FastStreamWorkbook()
    ws = wb.create_sheet("Policies")
    ws.freeze_panes = "A2"
    ws.append(["Name", "Count", "Enabled", "Note", "Link"])
    for i in range(row_count):
        link = FastCell(f"Rule-{i}", hyperlink=f"https://example.invalid/{i}")
        ws.append((f"pol_{i}", i, (i % 2 == 0), "café & <xml> 'quote'", link))
    ws.auto_filter.ref = f"A1:E{row_count + 1}"
    out = io.BytesIO()
    wb.save(out)
    return out.getvalue()


def test_fast_xlsx_batch_writes_complete_workbook_and_requires_native(monkeypatch: pytest.MonkeyPatch) -> None:
    import fwmigrate.source_reporting.fast_xlsx as fx

    # Exercise two full 1024-row batches and a partial tail with the authoritative native writer.
    native_bytes = _build_workbook(2500)
    wb_nat = openpyxl.load_workbook(io.BytesIO(native_bytes), data_only=True)
    ws_nat = wb_nat["Policies"]
    assert ws_nat.max_row == 2501
    assert ws_nat.freeze_panes == "A2"
    assert ws_nat.cell(2, 1).value == "pol_0"
    assert ws_nat.cell(2, 4).value == "café & <xml> 'quote'"
    assert ws_nat.cell(2, 5).hyperlink.target == "https://example.invalid/0"
    assert ws_nat.cell(2501, 5).hyperlink.target == "https://example.invalid/2499"

    monkeypatch.setattr(fx, "_fast_xlsx_native", None)
    with pytest.raises(ImportError, match="_fast_xlsx_native"):
        _build_workbook(1)


def test_shared_report_preparation_preserves_native_fallback_and_overflow(monkeypatch):
    import fwmigrate.source_reporting.excel_style as style
    import fwmigrate.source_reporting.fast_xlsx as fx
    from fwmigrate.source_reporting.cell_values import populated_column_indices

    headers = ("Name", "Empty", "Enabled", "Count", "Late")
    records = [{"Name": "one", "Enabled": False, "Empty": []},
               {"Name": "two", "Count": 0, "Late": {"value": "x"}}]
    assert populated_column_indices(headers, records, ("Name",)) == (0, 2, 3, 4)
    assert populated_column_indices(headers, [("one", [], False, 0, None)], ("Name",)) == (0, 2, 3)
    def build():
        workbook = FastStreamWorkbook()
        sheet = workbook.create_sheet("Values")
        sheet.append(["Text", "False", "Zero", "Overflow"])
        values, native = style.prepare_report_values(sheet, 2, (" =1+1", False, 0, "\x01" * 7000), readable=True)
        style.append_readable_report_row(sheet, 2, values, sanitize=native)
        output = io.BytesIO()
        workbook.save(output)
        return openpyxl.load_workbook(io.BytesIO(output.getvalue()))
    # An XML-prohibited control character may expand during sanitation.
    native = build()
    assert native["Values"]["A2"].value == "' =1+1"
    assert native["Values"]["B2"].value is False
    assert native["Values"]["C2"].value == 0
    assert "Text Overflow" in native.sheetnames
    native.close()

    monkeypatch.setattr(style, "_fast_xlsx_native", None)
    monkeypatch.setattr(fx, "_fast_xlsx_native", None)
    with pytest.raises(ImportError, match="_fast_xlsx_native"):
        build()


def test_compact_report_sheet_keeps_late_explicit_values_and_required_selectors():
    from fwmigrate.source_reporting.excel_style import write_compact_report_sheet

    workbook = FastStreamWorkbook()
    workbook.create_sheet("Summary")
    assert write_compact_report_sheet(workbook, "Unused", ("Name",), []) is None
    sheet = write_compact_report_sheet(
        workbook, "Rules", ("Name", "Unused", "Enabled", "Count", "Late", "Selector"),
        [("first", {}, False, None, None, []), ("second", [None], None, 0, "reported", [])],
        required=("Selector",), format_value=lambda value: str(value) if isinstance(value, list) else value,
    )
    assert sheet is not None
    output = io.BytesIO()
    workbook.save(output)
    result = openpyxl.load_workbook(io.BytesIO(output.getvalue()), read_only=True)
    try:
        assert result.sheetnames == ["Summary", "Rules"]
        assert list(result["Rules"].values)[2:] == [
            ("Name", "Enabled", "Count", "Late", "Selector"),
            ("first", False, None, None, "[]"),
            ("second", None, 0, "reported", "[]"),
        ]
    finally:
        result.close()


def test_shared_column_preparation_keeps_evidence_streaming_and_formats_conditions():
    from fwmigrate.source_reporting.cell_values import prepare_report_columns, match_conditions_text

    headers = ("Name", "Empty", "Enabled", "Count")
    rows = ({"Name": str(i), "Empty": {}, "Enabled": False, "Count": 0} for i in range(2))
    indices, records = prepare_report_columns(headers, rows)
    assert indices == (0, 2, 3)
    assert len(records) == 2
    assert prepare_report_columns(headers, iter(())) is None
    calls = []
    def evidence():
        for i in range(3):
            calls.append(i)
            yield (i, None, None, None)
    indices, records = prepare_report_columns(headers, evidence(), fixed=True)
    assert calls == [0]
    assert indices == (0, 1, 2, 3)
    assert len(list(records)) == 3
    assert calls == [0, 1, 2]
    assert match_conditions_text([("Disabled", False), ("Code", 0), ("Empty", []), (None, "Unverified")]) == "Disabled: False; Code: 0; Unverified"


def test_topology_outline_indentation_and_raw_names():
    from fwmigrate.source_reporting.excel_style import write_compact_report_sheet
    from fwmigrate.source_reporting.excel_topology import topology_rows

    records = [
        ("member", "bond", "physical"),
        ("bond", None, "aggregate"),
        ("orphan", "missing", "physical"),
        ("cycle-a", "cycle-b", "physical"),
        ("cycle-b", "cycle-a", "physical"),
        ("duplicate", None, "physical"),
        ("duplicate", None, "physical"),
        ("ambiguous", "duplicate", "physical"),
    ]
    for workbook in (FastStreamWorkbook(), openpyxl.Workbook()):
        if "Summary" not in workbook.sheetnames:
            workbook.create_sheet("Summary")
        sheet = write_compact_report_sheet(
            workbook, "Interfaces", ("Name", "Parent", "Type"),
            topology_rows(records, lambda row: row, identity=lambda row: row[0],
                          parent=lambda row: row[1], kind=lambda row: row[2]),
        )
        assert sheet is not None
        output = io.BytesIO()
        workbook.save(output)
        with io.BytesIO(output.getvalue()) as data:
            loaded = openpyxl.load_workbook(data)
            ws = loaded["Interfaces"]
            assert ws.sheet_properties.outlinePr.summaryBelow is False
            assert ws["A4"].value == "bond"
            assert ws["A5"].value == "member"
            assert ws["A5"].alignment.indent == 1
            assert ws.row_dimensions[5].outlineLevel == 1
            assert ws["A4"].font.color.rgb.endswith("2563EB")
            assert ws["A6"].value == "orphan"
            assert ws.row_dimensions[6].outlineLevel == 0
            names = [ws.cell(row, 1).value for row in range(4, 12)]
            assert names.count("duplicate") == 2
            assert all(ws.row_dimensions[row].outlineLevel == 0 for row in range(6, 12))
            loaded.close()


def test_topology_style_survives_native_readable_writer():
    from fwmigrate.source_reporting.excel_style import append_readable_report_row, prepare_report_values
    from fwmigrate.source_reporting.excel_topology import TopologyStyle, configure_topology_sheet, style_topology_row

    workbook = FastStreamWorkbook()
    sheet = workbook.create_sheet("Interfaces")
    configure_topology_sheet(sheet)
    sheet.append(("Name", "Type"))
    sheet.append(("parent", "aggregate"))
    values, native = prepare_report_values(sheet, 3, ("child", "vlan"), readable=True)
    values = style_topology_row(sheet, 3, ("Name", "Type"), values, TopologyStyle(1, "vlan"))
    append_readable_report_row(sheet, 3, values, sanitize=native)
    output = io.BytesIO()
    workbook.save(output)
    loaded = openpyxl.load_workbook(io.BytesIO(output.getvalue()))
    ws = loaded["Interfaces"]
    assert ws["A3"].value == "child"
    assert ws["A3"].alignment.indent == 1
    assert ws.row_dimensions[3].outlineLevel == 1
    assert ws.sheet_format.outlineLevelRow == 1
    assert ws["A3"].font.color.rgb.endswith("7C3AED")
    loaded.close()
