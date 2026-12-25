import io

from pathlib import Path

import pytest
from openpyxl import load_workbook

from fwmigrate.web import create_app, source_reporters
from tests.web.source_reporting_fixtures import PALO_SOURCE, FORTIGATE_SOURCE, EXCEL_SOURCE_CASES, ALL_VENDOR_SOURCE_CASES, _post

def test_streamed_excel_download_holds_and_releases_artifact_budget():
    artifact_limit = 8 * 1024 * 1024
    app = create_app({
        "TESTING": True,
        "MAX_EXPORT_ARTIFACT_BYTES": artifact_limit,
        "MAX_EXPORT_ARTIFACT_STORAGE_BYTES": artifact_limit,
        "EXPORT_ARTIFACT_SPOOL_THRESHOLD_BYTES": 1024,
    })
    response = app.test_client().post(
        "/api/extract/excel",
        data={
            "source_vendor": "fortigate",
            "file": (io.BytesIO(FORTIGATE_SOURCE.encode()), "sample.conf"),
        },
        content_type="multipart/form-data",
        buffered=False,
    )

    assert response.status_code == 200
    budget = app.extensions["artifact_storage_budget"]
    assert budget.reserved_bytes == artifact_limit
    response.close()
    assert budget.reserved_bytes == 0


def test_excel_artifact_limit_returns_413_and_releases_budget():
    app = create_app({
        "TESTING": True,
        "MAX_EXPORT_ARTIFACT_BYTES": 1024,
        "MAX_EXPORT_ARTIFACT_STORAGE_BYTES": 1024,
        "EXPORT_ARTIFACT_SPOOL_THRESHOLD_BYTES": 512,
    })
    response = app.test_client().post(
        "/api/extract/excel",
        data={
            "source_vendor": "fortigate",
            "file": (io.BytesIO(FORTIGATE_SOURCE.encode()), "sample.conf"),
        },
        content_type="multipart/form-data",
    )

    assert response.status_code == 413
    assert app.extensions["artifact_storage_budget"].reserved_bytes == 0

@pytest.mark.parametrize('profile', ['fast', 'full'])
@pytest.mark.parametrize('vendor,source', EXCEL_SOURCE_CASES, ids=[case[0] for case in EXCEL_SOURCE_CASES])
def test_all_vendor_exports_preserve_oversized_sanitized_evidence(profile, vendor, source):
    warning = 'x' * 32767 + '=retained-tail\x01 password overflow-secret'
    reporter = source_reporters.get(vendor)
    output = io.BytesIO()
    reporter.export_excel(reporter.analyze_source(source), output, profile=profile,
                          collection_status='PARTIAL', collection_warnings=[warning])
    workbook = load_workbook(output)
    rows = [row for row in list(workbook['Text Overflow'].values)[1:] if row[0] == 'Collection Evidence']
    reconstructed = ''.join(row[4] for row in rows)
    assert reconstructed == 'x' * 32767 + '=retained-tail\\u0001 password [REDACTED]'
    assert 'overflow-secret' not in str([row for sheet in workbook for row in sheet.values])
    assert all(cell.data_type != 'f' for row in workbook['Text Overflow'] for cell in row)


@pytest.mark.parametrize('profile', ['fast', 'full'])
def test_fortigate_excel_keeps_control_characters_and_all_large_group_members(profile):
    names = [f'member-{index:04}-' + 'x' * 48 for index in range(600)]
    source = ('config firewall address\n' + ''.join(
        f'edit {name}\nset subnet 192.0.2.1 255.255.255.255\nnext\n' for name in names)
        + 'end\nconfig firewall addrgrp\nedit large\nset comment "visible\x01é"\nset member '
        + ' '.join(names) + '\nnext\nend\n')
    client = create_app({'TESTING': True}).test_client()
    response = client.post('/api/extract/excel', data={'source_vendor': 'fortigate', 'excel_profile': profile,
        'file': (io.BytesIO(source.encode()), 'large.conf')}, content_type='multipart/form-data')
    assert response.status_code == 200, response.get_json()
    workbook = load_workbook(io.BytesIO(response.data))
    addrgrp_headers = [cell.value for cell in workbook['Address Groups'][3]]
    members_col = chr(ord('A') + addrgrp_headers.index('Members'))
    rows = list(workbook['Text Overflow'].values)[1:]
    members = ''.join(row[4] for row in rows if row[:2] == ('Address Groups', f'{members_col}4'))
    assert members.splitlines() == names
    assert any(cell.value == 'visible\\u0001é' for row in workbook['Address Groups'] for cell in row)
    if profile == 'full':
        inventory = ''.join(row[4] for row in rows if row[0] == 'FortiGate Source Inventory')
        assert all(name in inventory for name in names)


@pytest.mark.parametrize(("vendor", "filename", "source"), ALL_VENDOR_SOURCE_CASES)
def test_partial_snapshot_excel_preserves_collection_evidence(vendor, filename, source):
    from fwmigrate.collection.snapshot import FORMAT

    client = create_app({"TESTING": True}).test_client()
    parts = [{"name": "unavailable", "status": "PERMISSION_DENIED", "complete": False, "count": None}]
    snapshot = {
        "format": FORMAT, "vendor_id": vendor, "source_name": filename,
        "collection_method": "test", "status": "PARTIAL", "source_text": source,
        "parts": parts, "warnings": ["password evidence-secret", "=1+1"],
    }
    response = client.post("/api/extract/excel", json={
        "source_vendor": vendor, "source": snapshot, "excel_profile": "fast",
    })
    assert response.status_code == 200
    workbook = load_workbook(io.BytesIO(response.data))
    try:
        summary = {row[1]: row[2] for row in workbook["Summary"].values if len(row) >= 3 and row[1]}
        assert summary["Source File"] == filename
        assert summary["Collection Status"] == "PARTIAL"
        assert "Missing configuration is unknown" in summary["Collection Completeness"]
        evidence = workbook["Collection Evidence"]
        rows = list(evidence.values)
        assert ("unavailable", "PERMISSION_DENIED", False, None) in [row[:4] for row in rows]
        assert all(cell.data_type != "f" for row in evidence for cell in row)
        values = str([row for sheet in workbook for row in sheet.values])
        assert "evidence-secret" not in values
    finally:
        workbook.close()


@pytest.mark.parametrize("vendor,source", EXCEL_SOURCE_CASES)
@pytest.mark.parametrize("profile", ("fast", "full"))
def test_excel_rejects_failed_collection_snapshot(vendor, source, profile):
    from fwmigrate.collection.snapshot import FORMAT

    client = create_app({"TESTING": True}).test_client()
    response = client.post("/api/extract/excel", json={
        "source_vendor": vendor, "excel_profile": profile,
        "source": {"format": FORMAT, "vendor_id": vendor, "status": "FAILED", "source_text": source},
    })
    assert response.status_code == 400
    assert response.get_json()["error"] == "Invalid source configuration"


@pytest.mark.parametrize("vendor,source", EXCEL_SOURCE_CASES)
@pytest.mark.parametrize("profile", ("fast", "full"))
def test_uploaded_excel_preserves_filename_without_inventing_collection(vendor, source, profile):
    client = create_app({"TESTING": True}).test_client()
    response = client.post("/api/extract/excel", data={
        "source_vendor": vendor, "excel_profile": profile,
        "file": (io.BytesIO(source.encode()), "=source.conf"),
    })
    assert response.status_code == 200
    workbook = load_workbook(io.BytesIO(response.data))
    try:
        assert "Collection Evidence" not in workbook.sheetnames
        assert any(row[1] == "Source File" and row[2] == "'=source.conf"
                   for row in workbook["Summary"].values if len(row) >= 3)
        assert all(cell.data_type != "f" for row in workbook["Summary"] for cell in row)
    finally:
        workbook.close()


def test_panos_fast_does_not_build_source_appendix(monkeypatch):
    from fwmigrate.vendors.palo_alto.export.excel_rows import ROW_BUILDERS

    def unexpected_appendix(context):
        pytest.fail("FAST must skip XML appendix processing")

    monkeypatch.setitem(ROW_BUILDERS, "PAN-OS Source Appendix", unexpected_appendix)
    client = create_app({"TESTING": True}).test_client()
    response = client.post("/api/extract/excel", data={
        "source_vendor": "palo_alto", "excel_profile": "fast",
        "file": (io.BytesIO(PALO_SOURCE.encode()), "pan.xml"),
    })
    assert response.status_code == 200
    workbook = load_workbook(io.BytesIO(response.data))
    try:
        summary = str(list(workbook["Summary"].values))
        for name in ("PAN-OS Source Inventory", "Extraction Coverage", "PAN-OS Source Appendix"):
            assert name not in workbook.sheetnames
            assert name in summary
    finally:
        workbook.close()


def test_panos_excel_defaults_to_fast_and_explicit_full_is_preserved():
    client = create_app({"TESTING": True}).test_client()
    default = client.post("/api/extract/excel", buffered=True, data={
        "source_vendor": "palo_alto", "file": (io.BytesIO(PALO_SOURCE.encode()), "pan.xml"),
    })
    full = client.post("/api/extract/excel", buffered=True, data={
        "source_vendor": "palo_alto", "excel_profile": "full",
        "file": (io.BytesIO(PALO_SOURCE.encode()), "pan.xml"),
    })
    other = client.post("/api/extract/excel", buffered=True, data={
        "source_vendor": "fortigate", "file": (io.BytesIO(FORTIGATE_SOURCE.encode()), "source.conf"),
    })
    assert default.status_code == full.status_code == other.status_code == 200
    default_book, full_book, other_book = [load_workbook(io.BytesIO(item.data), read_only=True) for item in (default, full, other)]
    try:
        evidence_sheets = {"PAN-OS Source Inventory", "Extraction Coverage", "PAN-OS Source Appendix"}
        assert evidence_sheets <= set(full_book.sheetnames)
        assert evidence_sheets.isdisjoint(default_book.sheetnames)
        assert default_book["Addresses"]["A2"].value == "Back to Summary"
        assert "FortiGate" in str(other_book["Summary"]["A1"].value)
    finally:
        default_book.close()
        full_book.close()
        other_book.close()

def test_source_excel_rejects_missing_input_and_unknown_vendor():
    client = create_app({"TESTING": True}).test_client()

    missing = client.post("/api/extract/excel", data={"source_vendor": "fortigate"})
    assert missing.status_code == 400

    unknown = _post(client, "/api/preview", source_vendor="unknown")
    assert unknown.status_code == 400

def test_excel_unavailable_error_does_not_expose_exception_text(monkeypatch):
    import fwmigrate.web_api.source as source_api
    from fwmigrate.source_reporting import ExcelExportUnavailableError

    reporter = source_api.source_reporters.get('fortigate')
    monkeypatch.setattr(reporter, 'export_excel',
                        lambda *args, **kwargs: (_ for _ in ()).throw(ExcelExportUnavailableError('SYNTHETIC_EXPORT_SECRET')))
    response = create_app({'TESTING': True}).test_client().post('/api/extract/excel', data={
        'source_vendor': 'fortigate', 'file': (io.BytesIO(FORTIGATE_SOURCE.encode()), 'source.conf'),
    })
    assert response.status_code == 503
    assert response.get_json()['error'] == 'Excel export is unavailable for this source.'
    assert 'SYNTHETIC_EXPORT_SECRET' not in response.get_data(as_text=True)

def test_palo_alto_upload_cached_preview_and_excel_redact_secrets():
    client = create_app({"TESTING": True}).test_client()
    response = client.post("/api/preview", data={"source_vendor": "palo_alto", "file": (io.BytesIO(PALO_SOURCE.encode()), "pan.xml")}, content_type="multipart/form-data")
    assert response.status_code == 200
    payload = response.get_json()
    workbook = client.post("/api/extract/excel", json={"source_vendor": "palo_alto", "source": payload["source_evidence"]})
    assert workbook.status_code == 200
    assert b"palo-web-secret" not in response.data + workbook.data


@pytest.mark.parametrize('profile', ('fast', 'full'))
def test_palo_alto_excel_preserves_secret_like_object_names_after_upload(profile):
    client = create_app({'TESTING': True}).test_client()
    source = b'''<config><password>xml-secret</password><shared><address>
      <entry name="token object"><ip-netmask>192.0.2.1</ip-netmask></entry>
    </address></shared></config>'''
    preview = client.post('/api/preview', data={
        'source_vendor': 'palo_alto', 'file': (io.BytesIO(source), 'pan.xml'),
    })
    assert preview.status_code == 200
    evidence = preview.get_json()['source_evidence']
    response = client.post('/api/extract/excel', json={
        'source_vendor': 'palo_alto', 'source': evidence, 'excel_profile': profile,
    })
    assert response.status_code == 200
    workbook = load_workbook(io.BytesIO(response.data), read_only=True)
    try:
        names = [row[0] for row in workbook['Addresses'].iter_rows(min_row=4, values_only=True)]
        assert names == ['token object']
        values = str([row for sheet in workbook for row in sheet.values])
        assert 'xml-secret' not in values + str(evidence)
    finally:
        workbook.close()

@pytest.mark.parametrize("transport", ("upload", "preview"))
@pytest.mark.parametrize(("vendor", "fixture", "excluded"), (
    ("fortigate", "example_fortigate.conf", {"FortiGate Source Inventory", "Extraction Coverage"}),
    ("palo_alto", "example_palo_alto.xml", {"PAN-OS Source Inventory", "Extraction Coverage", "PAN-OS Source Appendix"}),
))
def test_excel_selector_reaches_real_vendor_profiles(vendor, fixture, excluded, transport, monkeypatch):
    client = create_app({"TESTING": True}).test_client()
    path = Path(__file__).parents[1] / "fixtures" / fixture
    source = path.read_bytes()
    filename = path.name
    evidence = None
    if transport == "preview":
        preview = client.post("/api/preview", data={
            "source_vendor": vendor, "file": (io.BytesIO(source), filename),
        }, content_type="multipart/form-data")
        assert preview.status_code == 200
        evidence = preview.get_json()["source_evidence"]
    import fwmigrate.source_reporting.excel_lifecycle as excel_lifecycle
    original_writer = excel_lifecycle._ReportExcelWriter
    original_fast_writer = excel_lifecycle._ReportFastExcelWriter
    write_modes = []

    def writer_factory(workbook, archive):
        write_modes.append(workbook.write_only)
        return original_writer(workbook, archive)

    def fast_writer_factory(workbook, archive):
        write_modes.append(workbook.write_only)
        return original_fast_writer(workbook, archive)

    monkeypatch.setattr(excel_lifecycle, "_ReportExcelWriter", writer_factory)
    monkeypatch.setattr(excel_lifecycle, "_ReportFastExcelWriter", fast_writer_factory)
    workbooks = {}
    for profile in ("fast", "full"):
        if transport == "preview":
            response = client.post("/api/extract/excel", json={
                "source_vendor": vendor, "excel_profile": profile, "source": evidence,
            })
        else:
            response = client.post("/api/extract/excel", data={
                "source_vendor": vendor, "excel_profile": profile,
                "file": (io.BytesIO(source), filename),
            }, content_type="multipart/form-data")
        assert response.status_code == 200, (vendor, profile, response.get_json())
        workbooks[profile] = load_workbook(io.BytesIO(response.data))
    assert write_modes == [True, vendor in {"fortigate", "palo_alto"}]
    fast, full = workbooks["fast"], workbooks["full"]
    if vendor in {"fortigate", "palo_alto"}:
        for workbook in (fast, full):
            assert "Collection Evidence" not in workbook.sheetnames
            assert "Collection Status" not in str(list(workbook["Summary"].values))
        assert "CONFIGURATION INVENTORY" in {row[0] for row in full["Summary"].values}
    if vendor == "palo_alto":
        for workbook in (fast, full):
            assert "Review Required" in workbook.sheetnames
            assert "Validation" not in workbook.sheetnames
    assert excluded <= set(full.sheetnames)
    assert excluded.isdisjoint(fast.sheetnames)
    assert set(fast.sheetnames) <= set(full.sheetnames)
    assert fast.sheetnames[0] == full.sheetnames[0] == "Summary"
    header_row = 3
    for name in fast.sheetnames:
        if name == "Summary":
            continue
        fast_sheet, full_sheet = fast[name], full[name]
        assert fast_sheet.sheet_view.showGridLines is not False
        assert full_sheet.sheet_view.showGridLines is not False
        fast_rows = list(fast_sheet.iter_rows(min_row=header_row, values_only=True))
        full_rows = list(full_sheet.iter_rows(min_row=header_row, values_only=True))
        if vendor == "fortigate" and name == "Unsupported":
            # FortiGate redirects its inventory reference in FAST exports.
            fast_rows = [row[:-1] for row in fast_rows]
            full_rows = [row[:-1] for row in full_rows]
        if name == "Review Required" and vendor in {"fortigate", "palo_alto"}:
            from tests.support.excel import comparable_review_rows

            inventory = "FortiGate Source Inventory" if vendor == "fortigate" else "PAN-OS Source Inventory"
            full_rows = comparable_review_rows(full_rows, inventory)
            fast_rows = comparable_review_rows(fast_rows, "Not included in FAST")
        assert fast_rows == full_rows, (vendor, name)
        assert fast_sheet.freeze_panes == full_sheet.freeze_panes
        if fast_sheet.max_row > header_row:
            assert fast_sheet.auto_filter.ref == full_sheet.auto_filter.ref, (vendor, name)
        for row in fast_sheet.iter_rows(min_row=header_row + 1):
            for cell in row:
                if vendor in {"fortigate", "palo_alto"} and cell.has_style:
                    assert cell.alignment.wrap_text and cell.alignment.vertical == "top"
                else:
                    assert not cell.has_style
        for column, dimension in full_sheet.column_dimensions.items():
            if dimension.hidden:
                assert fast_sheet.column_dimensions[column].hidden, (vendor, name, column)
    assert any(cell.hyperlink is not None for row in fast["Summary"] for cell in row)
    assert any(cell.hyperlink is not None for row in full["Summary"] for cell in row)


@pytest.mark.parametrize("vendor", ("fortigate", "palo_alto"))
def test_excel_selector_rejects_invalid_profiles_for_every_vendor(vendor):
    client = create_app({"TESTING": True}).test_client()
    response = client.post("/api/extract/excel", json={"source_vendor": vendor, "excel_profile": "invalid"})
    assert response.status_code == 400
    assert response.get_json()["error"] == "excel_profile must be one of: fast, full"

@pytest.mark.parametrize(("vendor", "filename", "source"), ALL_VENDOR_SOURCE_CASES)
def test_all_vendors_default_excel_export_has_back_to_summary_in_row_2(vendor, filename, source):
    client = create_app({"TESTING": True}).test_client()
    response = client.post(
        "/api/extract/excel",
        data={"source_vendor": vendor, "file": (io.BytesIO(source.encode()), filename)},
        content_type="multipart/form-data",
    )
    assert response.status_code == 200, (vendor, response.get_json())
    workbook = load_workbook(io.BytesIO(response.data))
    try:
        detail_sheets = [sheet for sheet in workbook.worksheets if sheet.title != "Summary"]
        assert detail_sheets
        for sheet in detail_sheets:
            assert sheet["A1"].value == sheet.title
            assert sheet["A2"].value == "Back to Summary"
            assert sheet["A2"].hyperlink is not None
            assert sheet["A2"].hyperlink.target == "#'Summary'!A1"
    finally:
        workbook.close()
