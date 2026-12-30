"""Runtime smoke for native loading and configuration processing."""

import io
import subprocess
import sys
from pathlib import Path

import pytest
from openpyxl import load_workbook

from fwmigrate.web import create_app
from tests.web.source_reporting_fixtures import ALL_VENDOR_SOURCE_CASES


@pytest.mark.parametrize(
    ("vendor", "filename", "source"),
    ALL_VENDOR_SOURCE_CASES,
    ids=[case[0] for case in ALL_VENDOR_SOURCE_CASES],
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
        for profile in ("fast", "full"):
            with upload("/api/extract/excel", excel_profile=profile) as exported:
                assert exported.status_code == 200, (vendor, profile, exported.get_json())
                workbook = load_workbook(io.BytesIO(exported.data), read_only=True)
                try:
                    assert "Summary" in workbook.sheetnames
                finally:
                    workbook.close()


ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.native
def test_required_native_runtime_loads():
    subprocess.run(
        [sys.executable, "scripts/build/verify_native_runtime.py", "--install-root", "src"],
        cwd=ROOT,
        check=True,
        timeout=60,
    )
