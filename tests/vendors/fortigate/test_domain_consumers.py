"""Canonical FortiGate consumers must work without temporary flat accessors."""

import ast
import io
from pathlib import Path
from types import SimpleNamespace

import pytest

from fwmigrate.application.source.object_evidence import build_usage
from fwmigrate.conversion.fortigate_to_palo_alto import FortiGateToPaloAltoPlanner
from fwmigrate.vendors.fortigate.model._collections import COLLECTION_DOMAINS, DOMAIN_COLLECTIONS
from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter


ROOT = Path(__file__).resolve().parents[3]


@pytest.mark.parametrize("fixture", [
    "multi_vendor_explicit.conf", "multi_vendor_blockers.conf",
    "identity_authentication_full.conf", "p0_edge_cases.conf", "p0_migration_critical.conf",
])
def test_representative_pipeline_without_flat_accessors(fixture):
    source = (ROOT / "tests/fixtures/fortigate" / fixture).read_text(encoding="utf8")
    reporter = FortiGateSourceReporter()
    analysis = reporter.analyze_source(source)
    assert analysis.extracted.config.objects is not None
    assert not hasattr(analysis.extracted.config, "addresses")
    assert reporter.build_preview(analysis)["sections"]
    assert reporter.build_preview(analysis, defer_details=True)["sections"]
    workbook = io.BytesIO()
    reporter.export_excel(analysis, workbook, profile="fast", source_name="synthetic.conf")
    assert workbook.tell() > 0
    FortiGateToPaloAltoPlanner().plan(analysis.extracted.config, analysis.derived)
    entry = SimpleNamespace(source_vendor="fortigate", analysis=analysis, collection_status=None)
    assert build_usage(entry) is not None


def test_no_flat_access_on_known_fortigate_root_variables():
    roots = {"config", "context.config", "self.config"}
    base = ROOT / "src/fwmigrate"
    paths = [
        *(base / "vendors/fortigate").rglob("*.py"),
        *(base / "conversion/fortigate_to_palo_alto").rglob("*.py"),
    ]
    failures = []
    for path in paths:
        relative = path.relative_to(base).as_posix()
        if relative.endswith("/model/_collections.py") or "/extraction/" in relative:
            continue
        tree = ast.parse(path.read_text(encoding="utf8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Attribute) or node.attr not in COLLECTION_DOMAINS:
                continue
            if node.attr == "certificates":
                continue  # The root owns the certificate aggregate.
            allowed = roots if relative.startswith("vendors/") else {"source", "config", "ctx.config"}
            if ast.unparse(node.value) in allowed:
                failures.append(f"{relative}:{node.lineno} {ast.unparse(node)}")
    assert not failures, "\n".join(failures)


def test_root_contains_only_domain_fields():
    domains = set(DOMAIN_COLLECTIONS)
    assert set(FortiGateConfig.model_fields) == domains
    assert set(FortiGateConfig.model_json_schema()["properties"]) == domains
    for name in COLLECTION_DOMAINS.keys() - domains:
        assert not hasattr(FortiGateConfig(), name)
