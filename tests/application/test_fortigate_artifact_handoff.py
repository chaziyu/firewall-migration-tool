"""Tests for FortiGate Excel artifact handoff, stream ownership, and conversion guard."""

from __future__ import annotations

import io
from unittest.mock import patch

import pytest

from fwmigrate.application.contracts import SourceInput
from fwmigrate.application.dependencies import build_application_dependencies
from fwmigrate.application.source.export import SourceExportService, source_workbook_filename
from fwmigrate.application.source.intake import SourceIntakeService
from fwmigrate.collection.contracts import CollectionStatus
from fwmigrate.conversion.engine import require_complete_collection
from fwmigrate.source_reporting import ExcelExportProfile, XLSX_MIMETYPE, source_reporters
from fwmigrate.source_reporting.builtin import register_builtin_source_reporters
from fwmigrate.vendors.fortigate import source_report

SAMPLE = b"""#config-version=FGT60F-7.4.3-FW-build2573-240201:opmode=0:vdom=0
config system global
    set hostname "fw-export"
end
config firewall address
    edit "lan-net"
        set subnet 10.10.0.0 255.255.255.0
    next
end
"""


def test_export_excel_bytes_and_stream_ownership_and_no_reanalysis():
    register_builtin_source_reporters()
    deps = build_application_dependencies(source_reporters=source_reporters, use_cache=False)
    entry = SourceIntakeService(deps).analyze(SourceInput(vendor="fortigate", raw_bytes=SAMPLE, filename="site.conf"))
    export_svc = SourceExportService(deps)

    with patch.object(source_report, "parse_fortigate_config", wraps=source_report.parse_fortigate_config) as spy:
        artifact_bytes = export_svc.export_excel(entry, profile=ExcelExportProfile.FAST)
        assert artifact_bytes.filename == source_workbook_filename("site.conf", "fortigate", ExcelExportProfile.FAST)
        assert artifact_bytes.mimetype == XLSX_MIMETYPE
        assert isinstance(artifact_bytes.content, bytes) and len(artifact_bytes.content) > 0
        artifact_bytes.close()

        stream = io.BytesIO()
        artifact_stream = export_svc.export_excel(entry, profile=ExcelExportProfile.FULL, output=stream)
        assert artifact_stream.content is stream
        assert stream.closed is False
        assert stream.tell() == 0
        assert len(stream.read()) > 0
        artifact_stream.close()
        assert stream.closed is True

        assert spy.call_count == 0


def test_export_excel_closes_output_stream_on_failure():
    register_builtin_source_reporters()
    deps = build_application_dependencies(source_reporters=source_reporters, use_cache=False)
    entry = SourceIntakeService(deps).analyze(SourceInput(vendor="fortigate", raw_bytes=SAMPLE, filename="site.conf"))
    export_svc = SourceExportService(deps)

    stream = io.BytesIO()
    with patch.object(source_reporters.get("fortigate"), "export_excel", side_effect=RuntimeError("write fail")):
        with pytest.raises(RuntimeError, match="write fail"):
            export_svc.export_excel(entry, profile=ExcelExportProfile.FAST, output=stream)
    assert stream.closed is True


def test_require_complete_collection_rejects_partial_source():
    register_builtin_source_reporters()
    deps = build_application_dependencies(source_reporters=source_reporters, use_cache=False)
    entry = SourceIntakeService(deps).analyze(SourceInput(vendor="fortigate", raw_bytes=SAMPLE, filename="site.conf"))
    partial = type(entry)(
        source_vendor=entry.source_vendor,
        source_digest=entry.source_digest,
        analysis=entry.analysis,
        source_name=entry.source_name,
        collection_status=CollectionStatus.PARTIAL,
        evidence=entry.evidence,
    )
    with pytest.raises(ValueError):
        require_complete_collection(partial)
