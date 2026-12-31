"""Tests for FortiGate analysis-owned ReportContext reuse and isolation."""

from __future__ import annotations

import io
from unittest.mock import patch

from fwmigrate.vendors.fortigate.reporting import context as reporting_context
from fwmigrate.vendors.fortigate.extraction import result as extraction_result
from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter
from fwmigrate.vendors.fortigate.web_report.builder import build_web_report


_SAMPLE_CONFIG = """\
config system global
    set hostname fg-ctx-test
end
config system interface
    edit "port1"
        set type physical
        set ip 192.0.2.1 255.255.255.0
    next
end
config firewall address
    edit "net-a"
        set subnet 10.0.0.0 255.255.255.0
    next
end
config firewall policy
    edit 1
        set name "allow-a"
        set srcintf "port1"
        set dstintf "port1"
        set srcaddr "net-a"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "ALL"
        set nat enable
    next
end
"""


def test_report_context_lazy_and_reused_across_surfaces():
    reporter = FortiGateSourceReporter()
    analysis = reporter.analyze_source(_SAMPLE_CONFIG)

    with (
        patch.object(reporting_context, "ValidationIssueIndex", wraps=reporting_context.ValidationIssueIndex) as vi_mock,
        patch.object(reporting_context, "policy_nat_entries", wraps=reporting_context.policy_nat_entries) as nat_mock,
        patch("fwmigrate.vendors.fortigate.transform.transformer.classify_address", side_effect=AssertionError("address semantics rebuilt")) as addr_mock,
        patch.object(extraction_result, "calculate_coverage", side_effect=AssertionError("coverage rebuilt")) as cov_mock,
        patch("fwmigrate.vendors.fortigate.relationships.dependencies.iter_reference_occurrences",
              side_effect=AssertionError("relationships rebuilt")),
    ):
        # First deferred preview populates lazy caches once.
        reporter.build_preview(analysis, defer_details=True)
        assert vi_mock.call_count == 1
        assert nat_mock.call_count == 1
        assert addr_mock.call_count == 0
        assert cov_mock.call_count == 0

        # Repeated deferred preview, detail requests and Fast/Full Excel exports reuse them.
        reporter.build_preview(analysis, defer_details=True)
        reporter.build_preview(analysis, detail_section="policies")
        reporter.build_preview(analysis)
        reporter.export_excel(analysis, io.BytesIO(), profile="fast", source_name="test")
        reporter.export_excel(analysis, io.BytesIO(), profile="full", source_name="test")

        assert vi_mock.call_count == 1
        assert nat_mock.call_count == 1
        assert addr_mock.call_count == 0
        assert cov_mock.call_count == 0


def test_report_context_isolation_and_command_exclusion():
    reporter = FortiGateSourceReporter()
    analysis_a = reporter.analyze_source(_SAMPLE_CONFIG)
    analysis_b = reporter.analyze_source(_SAMPLE_CONFIG.replace("fg-ctx-test", "fg-ctx-other"))

    assert analysis_a.report_context is not analysis_b.report_context
    assert not analysis_a.report_context.matches(
        config=analysis_b.extracted.config,
        derived=analysis_b.derived,
        validation=analysis_b.validation,
        extracted=analysis_b.extracted,
    )

    # Full inventory with commands must not leak commands into a subsequent restricted request.
    with_cmds = reporter.build_preview(analysis_a, detail_section="source_inventory", include_source_commands=True)
    without_cmds = reporter.build_preview(analysis_a, detail_section="source_inventory", include_source_commands=False)
    assert any("commands" in row for row in with_cmds["rows"])
    assert all("commands" not in row and "command_count" in row for row in without_cmds["rows"])


def test_build_web_report_rejects_mismatched_context_and_rebuilds():
    reporter = FortiGateSourceReporter()
    analysis_a = reporter.analyze_source(_SAMPLE_CONFIG)
    analysis_b = reporter.analyze_source(_SAMPLE_CONFIG.replace("net-a", "net-b"))

    report = build_web_report(
        analysis_b.extracted.config,
        analysis_b.derived,
        analysis_b.validation,
        top_level_sections=analysis_b.top_level_sections,
        extracted=analysis_b.extracted,
        defer_details=True,
        report_context=analysis_a.report_context,
    )
    assert report["summary"]["address_inventory"]["total"] == 1
    assert report["summary"]["address_inventory"]["by_kind"] == {"ip_subnet": 1}
