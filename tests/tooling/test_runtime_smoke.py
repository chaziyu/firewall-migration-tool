"""Minimal application smoke: upload, parse and export a real configuration."""

import io

import pytest
from openpyxl import load_workbook

from fwmigrate.web import create_app
from tests.web.source_reporting_fixtures import FORTIGATE_SOURCE, PALO_SOURCE


@pytest.mark.parametrize(
    ("vendor", "filename", "source"),
    [
        ("fortigate", "sample.conf", FORTIGATE_SOURCE),
        ("palo_alto", "sample.xml", PALO_SOURCE),
    ],
)
def test_configuration_runtime(vendor, filename, source):
    app = create_app({"TESTING": True, "WEB_MODE": "local", "LIFECYCLE_CATALOG_ONLINE": False})
    with app.test_client() as client:
        assert client.get("/api/capabilities").status_code == 200

        def upload(route, **fields):
            return client.post(
                route,
                data={
                    "source_vendor": vendor,
                    "file": (io.BytesIO(source.encode()), filename),
                    **fields,
                },
                content_type="multipart/form-data",
            )

        preview = upload("/api/preview")
        assert preview.status_code == 200, preview.get_json()
        assert preview.get_json()["sections"]
        with upload("/api/extract/excel", excel_profile="fast") as exported:
            assert exported.status_code == 200
            workbook = load_workbook(io.BytesIO(exported.data), read_only=True)
            try:
                assert "Summary" in workbook.sheetnames
            finally:
                workbook.close()
