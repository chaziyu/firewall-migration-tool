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
    monkeypatch.setenv("FWMIGRATE_NATIVE_MODE", "required")
    # 2500 rows spans two full 1024-row batches + a partial tail batch
    native_bytes = _build_workbook(2500)

    monkeypatch.setenv("FWMIGRATE_NATIVE_MODE", "off")
    import importlib
    import fwmigrate.source_reporting.fast_xlsx as fx

    importlib.reload(fx)
    try:
        wb = fx.FastStreamWorkbook()
        ws = wb.create_sheet("Policies")
        ws.freeze_panes = "A2"
        ws.append(["Name", "Count", "Enabled", "Note", "Link"])
        for i in range(2500):
            link = fx.FastCell(f"Rule-{i}", hyperlink=f"https://example.invalid/{i}")
            ws.append((f"pol_{i}", i, (i % 2 == 0), "café & <xml> 'quote'", link))
        ws.auto_filter.ref = "A1:E2501"
        out = io.BytesIO()
        wb.save(out)
        py_bytes = out.getvalue()
    finally:
        monkeypatch.setenv("FWMIGRATE_NATIVE_MODE", "auto")
        importlib.reload(fx)

    wb_nat = openpyxl.load_workbook(io.BytesIO(native_bytes), data_only=True)
    wb_py = openpyxl.load_workbook(io.BytesIO(py_bytes), data_only=True)
    ws_nat = wb_nat["Policies"]
    ws_py = wb_py["Policies"]
    assert ws_nat.max_row == ws_py.max_row == 2501
    assert ws_nat.freeze_panes == ws_py.freeze_panes == "A2"
    assert list(ws_nat.iter_rows(values_only=True)) == list(ws_py.iter_rows(values_only=True))
    assert ws_nat.cell(2, 5).hyperlink.target == "https://example.invalid/0"
    assert ws_nat.cell(2501, 5).hyperlink.target == "https://example.invalid/2499"
