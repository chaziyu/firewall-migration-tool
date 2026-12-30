"""Shared Excel input safety: XML encoding, formulas and lossless overflow."""

from io import BytesIO

import pytest
from openpyxl import Workbook, load_workbook

from fwmigrate.source_reporting.excel_style import (
    append_report_row, excel_safe_value, finish_report_workbook, write_report_summary,
)


@pytest.mark.parametrize('write_only', [False, True])
def test_invalid_xml_characters(write_only):
    value = '=é\x00\x01\x0b\x0c\x1f\ufffe\uffff\ud800\t\r\n漢字😀'
    expected = "'=é\\u0000\\u0001\\u000b\\u000c\\u001f\\ufffe\\uffff\\ud800\t\r\n漢字😀"
    assert excel_safe_value(value) == expected
    assert excel_safe_value(expected) == expected
    workbook = Workbook(write_only=write_only)
    sheet = workbook.create_sheet('Report') if write_only else workbook.active
    append_report_row(sheet, ['Evidence'])
    append_report_row(sheet, [value])
    output = BytesIO()
    workbook.save(output)
    restored = load_workbook(output)
    assert restored.active['A4'].value in (expected, expected.replace('\r\n', '\n'))
    assert restored.active['A4'].data_type == 's'


def test_formula_injection():
    for write_only in (False, True):
        workbook = Workbook(write_only=write_only)
        sheet = workbook.create_sheet("Report") if write_only else workbook.active
        values = ("=1+1", "+SUM(A1:A2)", "-2+3", "@cmd", "\t=1+1", "\r=1+1", "\n=1+1",
                  "  =1+1", " \t@cmd", "  +cmd", "  -cmd", "safe", 0, -2, False, None)
        append_report_row(sheet, tuple(str(index) for index in range(len(values))))
        append_report_row(sheet, values)
        output = BytesIO()
        workbook.save(output)
        restored = load_workbook(BytesIO(output.getvalue()), read_only=True).active
        row = next(restored.iter_rows(min_row=4, max_row=4, max_col=len(values)))
        actual = [cell.value for cell in row]
        expected = ["'" + value for value in values[:11]] + list(values[11:])
        assert actual[:5] == expected[:5]
        assert actual[5] in ("'\r=1+1", "'\n=1+1")
        assert actual[6:] == expected[6:]
        assert all(cell.data_type != "f" for cell in row)


@pytest.mark.parametrize('write_only', [False, True])
@pytest.mark.parametrize('value', ['x' * 32767, 'x' * 32768, 'x' * 32767 + '=1+1',
                                 '=1+1' + '\x01' * 12000],
                         ids=['boundary', 'overflow', 'formula-chunk', 'escaped-overflow'])
def test_large_text_overflow(write_only, value):
    workbook = Workbook(write_only=write_only)
    if not write_only:
        workbook.remove(workbook.active)
    summary = workbook.create_sheet('Summary')
    detail = workbook.create_sheet('Evidence')
    append_report_row(detail, ['Value', 'Repeated'])
    append_report_row(detail, [value, value])
    write_report_summary(summary, title='Report', metadata=[('Long source', value)], profile='FULL',
                         validation=[], inventory=[])
    finish_report_workbook(workbook)
    output = BytesIO()
    workbook.save(output)
    restored = load_workbook(output)
    expected = excel_safe_value(value)
    if len(expected) <= 32767:
        assert 'Text Overflow' not in restored.sheetnames
        assert restored['Evidence']['A4'].value == expected
        return
    overflow = restored['Text Overflow']
    for sheet_name, coordinate in [('Evidence', 'A4'), ('Evidence', 'B4'), ('Summary', 'C4')]:
        rows = [row for row in list(overflow.values)[3:] if row[:2] == (sheet_name, coordinate)]
        assert ''.join(row[4] for row in rows) == expected
        assert restored[sheet_name][coordinate].value.startswith('See Text Overflow:')
    assert all(cell.data_type != 'f' for row in overflow for cell in row)
    assert all(len(str(cell.value or '')) <= 32767 for row in overflow for cell in row)
