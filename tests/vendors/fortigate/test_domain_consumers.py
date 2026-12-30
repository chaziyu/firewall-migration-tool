"""Representative FortiGate source processing and reporting workflows."""

import io
from pathlib import Path
from types import SimpleNamespace

import pytest

from fwmigrate.application.source.object_evidence import build_usage
from fwmigrate.conversion.fortigate_to_palo_alto import FortiGateToPaloAltoPlanner
from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter


ROOT = Path(__file__).resolve().parents[3]


@pytest.mark.parametrize("fixture", [
    "multi_vendor_explicit.conf", "multi_vendor_blockers.conf",
    "identity_authentication_full.conf", "p0_edge_cases.conf", "p0_migration_critical.conf",
])
def test_representative_pipeline(fixture):
    source = (ROOT / "tests/fixtures/fortigate" / fixture).read_text(encoding="utf8")
    reporter = FortiGateSourceReporter()
    analysis = reporter.analyze_source(source)
    assert analysis.extracted.config.objects is not None
    assert reporter.build_preview(analysis)["sections"]
    assert reporter.build_preview(analysis, defer_details=True)["sections"]
    workbook = io.BytesIO()
    reporter.export_excel(analysis, workbook, profile="fast", source_name="synthetic.conf")
    assert workbook.tell() > 0
    FortiGateToPaloAltoPlanner().plan(analysis.extracted.config, analysis.derived)
    entry = SimpleNamespace(source_vendor="fortigate", analysis=analysis, collection_status=None)
    assert build_usage(entry) is not None
