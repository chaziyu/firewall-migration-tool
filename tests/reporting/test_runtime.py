"""Shared reporting runtime contracts: failures, capacity and workbook limits."""

from io import BytesIO
import json
from pathlib import Path
import xml.etree.ElementTree as ET
from zipfile import ZipFile

import pytest
from openpyxl import Workbook, load_workbook
from openpyxl.worksheet._writer import ALL_TEMP_FILES

from fwmigrate.source_reporting.excel_lifecycle import new_report_workbook, report_workbook, save_report_workbook
from fwmigrate.source_reporting.excel_style import append_readable_report_row, check_report_dimensions
from fwmigrate.source_reporting.options import ExcelReportLimitError
from fwmigrate.source_reporting.web_report import REPORT_SECTIONS, normalize_web_report
from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter
from fwmigrate.web import create_app


SOURCE = 'config firewall address\n edit host\n set subnet 192.0.2.1 255.255.255.255\n next\nend'
EVIDENCE = {'vendor': 'fortigate', 'source_text': SOURCE, 'source_name': 'review.conf'}


def _reporter_failure_cleanup(failure):
    reporter = FortiGateSourceReporter()
    analysis = reporter.analyze_source(SOURCE)
    with report_workbook(Workbook(write_only=True)) as other:
        other.create_sheet('Still writing').append(['retained'])
        existing = set(ALL_TEMP_FILES)
        with pytest.MonkeyPatch.context() as mp:
            if failure == 'rows':
                from fwmigrate.source_reporting.fast_xlsx import FastWorksheet
                original = FastWorksheet.append
                calls = 0

                def broken(sheet, values):
                    nonlocal calls
                    calls += 1
                    if calls == 5:
                        raise RuntimeError('row failure')
                    return original(sheet, values)

                mp.setattr(FastWorksheet, 'append', broken)
            else:
                def fail_write(*args, **kwargs):
                    raise RuntimeError('save failure')

                mp.setattr('fwmigrate.source_reporting.excel_lifecycle._ReportFastExcelWriter.write_worksheet', fail_write)
                mp.setattr('fwmigrate.source_reporting.excel_lifecycle._ReportExcelWriter.write_worksheet', fail_write)
            with pytest.raises(RuntimeError, match='failure'):
                reporter.export_excel(analysis, BytesIO(), profile='fast')
        assert set(ALL_TEMP_FILES) == existing
        assert all(Path(path).exists() for path in existing)
        output = BytesIO()
        save_report_workbook(other, output)
        assert load_workbook(output).active['A1'].value == 'retained'


def _zip_failure_cleanup(write_only):
    before = set(ALL_TEMP_FILES)
    archives = []

    def fail(archive, *args, **kwargs):
        archives.append(archive)
        raise OSError('storage failure')

    with pytest.raises(OSError, match='storage failure'):
        with report_workbook(Workbook(write_only=write_only)) as workbook:
            sheet = workbook.create_sheet('Rows') if write_only else workbook.active
            sheet.append(['row'])
            with pytest.MonkeyPatch.context() as mp:
                mp.setattr(ZipFile, 'write', fail)
                save_report_workbook(workbook, BytesIO())
    assert set(ALL_TEMP_FILES) == before
    assert archives and all(archive.fp is None for archive in archives)


def _service_failure_cleanup(monkeypatch):
    from fwmigrate.application.contracts import SourceInput
    from fwmigrate.application.dependencies import build_application_dependencies
    from fwmigrate.application.source.export import SourceExportService
    from fwmigrate.application.source.intake import SourceIntakeService
    from fwmigrate.source_reporting import ExcelExportProfile, source_reporters
    from fwmigrate.source_reporting.builtin import register_builtin_source_reporters

    register_builtin_source_reporters()
    deps = build_application_dependencies(source_reporters=source_reporters, use_cache=False)
    entry = SourceIntakeService(deps).analyze(
        SourceInput(vendor="fortigate", raw_bytes=SOURCE.encode(), filename="site.conf")
    )

    def fail_export(*args, **kwargs):
        raise RuntimeError("write fail")

    stream = BytesIO()
    monkeypatch.setattr(source_reporters.get("fortigate"), "export_excel", fail_export)
    with pytest.raises(RuntimeError, match="write fail"):
        SourceExportService(deps).export_excel(entry, profile=ExcelExportProfile.FAST, output=stream)
    assert stream.closed


@pytest.mark.parametrize('failure', ['rows', 'save', 'zip-normal', 'zip-streaming', 'service'])
def test_export_failure_cleanup(failure, monkeypatch):
    if failure == 'service':
        _service_failure_cleanup(monkeypatch)
    elif failure.startswith('zip-'):
        _zip_failure_cleanup(failure == 'zip-streaming')
    else:
        _reporter_failure_cleanup(failure)


@pytest.mark.parametrize('close_early', [False, True])
def test_concurrent_export_recovery(close_early):
    app = create_app({'TESTING': True, 'MAX_CONCURRENT_EXPORTS': 1})
    client = app.test_client()
    payload = {'source_vendor': 'fortigate', 'source': EVIDENCE}
    response = client.post('/api/extract/excel', json=payload)
    assert response.status_code == 200
    busy = client.post('/api/extract/excel', json=payload)
    assert busy.status_code == 429 and busy.json['error_code'] == 'export_busy'
    assert client.get('/api/vendors').status_code == 200
    if not close_early:
        assert response.data.startswith(b'PK')
    response.close()
    response.close()  # Duplicate close must not over-release a bounded semaphore.
    assert client.post('/api/extract/excel', json=payload, buffered=True).status_code == 200
    assert client.post('/api/extract/excel', json={}, buffered=True).status_code == 400
    assert client.post('/api/extract/excel', json=payload, buffered=True).status_code == 200


@pytest.mark.parametrize('streaming', [False, True])
def test_workbook_integrity(streaming):
    output = BytesIO()
    with report_workbook(new_report_workbook(write_only=streaming)) as workbook:
        sheet = workbook.create_sheet('Report') if streaming else workbook.active
        sheet.append(['runtime', 42])
        save_report_workbook(workbook, output)

    with ZipFile(output) as archive:
        assert archive.testzip() is None
        for name in archive.namelist():
            if name.endswith(('.xml', '.rels')):
                ET.fromstring(archive.read(name))
        # Excel can reject an invalid DrawingML theme even if openpyxl accepts it.
        theme = ET.fromstring(archive.read('xl/theme/theme1.xml'))
        ns = {'a': 'http://schemas.openxmlformats.org/drawingml/2006/main'}
        for tag in ('fillStyleLst', 'lnStyleLst', 'effectStyleLst', 'bgFillStyleLst'):
            element = theme.find(f'.//a:fmtScheme/a:{tag}', ns)
            assert element is not None and len(element) >= 3

    restored = load_workbook(output, read_only=True)
    try:
        assert next(restored.active.values) == ('runtime', 42)
    finally:
        restored.close()


def test_workbook_dimension_limits():
    check_report_dimensions(1_048_576, 16_384)
    for row, columns in [(1_048_577, 1), (1, 16_385)]:
        with pytest.raises(ExcelReportLimitError):
            check_report_dimensions(row, columns)


@pytest.mark.parametrize('native', [False, True])
def test_streaming_memory_bounds(native):
    workbook = new_report_workbook() if native else Workbook(write_only=True)
    output = BytesIO()
    payload = 'line one\nline two\nline three'
    with report_workbook(workbook):
        sheet = workbook.create_sheet('Rows')
        for row in range(1, 2501):
            append_readable_report_row(sheet, row, [payload])
            assert not sheet.row_dimensions
        if native:
            # Exercise the batched path as well; pending rows cannot grow with the report.
            for row in range(2500):
                sheet.append([row, payload])
                assert len(sheet._pending_batch) < sheet._batch_size
        save_report_workbook(workbook, output)
    restored = load_workbook(output, read_only=True)
    try:
        count = 5000 if native else 2500
        assert sum(1 for _ in restored.active.values) == count
    finally:
        restored.close()

def test_web_report_runtime_contract():
    source = {"summary": {}, "interface_topology": [{"name": "wan"}], "source_digest": "a" * 64}
    report = normalize_web_report(source, "fortigate")
    assert report["schema_version"] == 2
    assert report["vendor"] == "fortigate"
    assert report["source_digest"] == source["source_digest"]
    assert report["sections"]["interfaces"] == source["interface_topology"]
    assert all(isinstance(report["sections"][name], list) for name in REPORT_SECTIONS)
    assert json.loads(json.dumps(report)) == report
    assert source["summary"] == {} and "sections" not in source
