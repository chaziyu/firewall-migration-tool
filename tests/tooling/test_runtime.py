"""Runtime smoke for native loading and configuration processing."""

import io
import subprocess
import sys
from pathlib import Path

import pytest
from openpyxl import load_workbook

from tests.support.web import make_client
from tests.web.source_reporting_fixtures import ALL_VENDOR_SOURCE_CASES


@pytest.mark.parametrize(
    ("vendor", "filename", "source"),
    ALL_VENDOR_SOURCE_CASES,
    ids=[case[0] for case in ALL_VENDOR_SOURCE_CASES],
)
def test_configuration_runtime(vendor, filename, source):
    with make_client(WEB_MODE="local", LIFECYCLE_CATALOG_ONLINE=False) as client:
        assert client.get("/api/capabilities").status_code == 200

        def upload(route, **fields):
            return client.post(
                route,
                data={"source_vendor": vendor, **fields},
                files={"file": (filename, source.encode(), "application/octet-stream")},
            )

        preview = upload("/api/preview")
        assert preview.status_code == 200, preview.json()
        assert preview.json()["sections"]
        for profile in ("fast", "full"):
            with client.stream(
                "POST",
                "/api/extract/excel",
                data={"source_vendor": vendor, "excel_profile": profile},
                files={"file": (filename, source.encode(), "application/octet-stream")},
            ) as exported:
                body = exported.read()
                assert exported.status_code == 200, (vendor, profile, body)
                workbook = load_workbook(io.BytesIO(body), read_only=True)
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
