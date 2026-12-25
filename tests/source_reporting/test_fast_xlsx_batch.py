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


def test_fast_xlsx_batch_parity_native_vs_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    import fwmigrate.source_reporting.fast_xlsx as fx

    # Reloading the module invalidates FastWorksheet identities held by other exporters.
    # Exercise two full 1024-row batches and a partial tail with the configured writer.
    monkeypatch.setattr(fx, "_excel_batch_enabled", True)
    native_bytes = _build_workbook(2500)
    monkeypatch.setattr(fx, "_fast_xlsx_native", None)
    py_bytes = _build_workbook(2500)

    wb_nat = openpyxl.load_workbook(io.BytesIO(native_bytes), data_only=True)
    wb_py = openpyxl.load_workbook(io.BytesIO(py_bytes), data_only=True)
    ws_nat = wb_nat["Policies"]
    ws_py = wb_py["Policies"]
    assert ws_nat.max_row == ws_py.max_row == 2501
    assert ws_nat.freeze_panes == ws_py.freeze_panes == "A2"
    assert list(ws_nat.iter_rows(values_only=True)) == list(ws_py.iter_rows(values_only=True))
    assert ws_nat.cell(2, 5).hyperlink.target == "https://example.invalid/0"
    assert ws_nat.cell(2501, 5).hyperlink.target == "https://example.invalid/2499"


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
    monkeypatch.setattr(style, "_fast_xlsx_native", None)
    monkeypatch.setattr(fx, "_fast_xlsx_native", None)
    fallback = build()
    assert native.sheetnames == fallback.sheetnames
    for name in native.sheetnames:
        assert list(native[name].values) == list(fallback[name].values)
    assert native["Values"]["A2"].value == "' =1+1"
    assert native["Values"]["B2"].value is False
    assert native["Values"]["C2"].value == 0
    assert "Text Overflow" in native.sheetnames
    native.close()
    fallback.close()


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
