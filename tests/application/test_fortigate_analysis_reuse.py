"""Verify FortiGate core analysis pipeline runs once on cold miss and zero times on warm reuse."""

from __future__ import annotations

from contextlib import ExitStack
from unittest.mock import patch

from fwmigrate.application.contracts import SourceInput
from fwmigrate.application.dependencies import build_application_dependencies
from fwmigrate.application.source.analysis import SourceAnalysisService
from fwmigrate.application.source.export import SourceExportService
from fwmigrate.application.source.intake import SourceIntakeService
from fwmigrate.application.source.preview import SourcePreviewService
from fwmigrate.application.source.session import SourceSessionCoordinator
from fwmigrate.infrastructure.cache import AnalysisCache, SealedSourceStore, SourceSessionStore
from fwmigrate.source_reporting import ExcelExportProfile, source_reporters
from fwmigrate.source_reporting.builtin import register_builtin_source_reporters
from fwmigrate.vendors.fortigate import source_report

SAMPLE = """#config-version=FGT60F-7.4.3-FW-build2573-240201:opmode=0:vdom=0
config system global
    set hostname "fw-reuse"
end
config firewall address
    edit "lan-net"
        set subnet 10.0.0.0 255.255.255.0
    next
end
config firewall policy
    edit 1
        set name "allow-lan"
        set srcintf "port1"
        set dstintf "port2"
        set srcaddr "lan-net"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "ALL"
    next
end
"""


def _deps(*, use_cache: bool = True):
    register_builtin_source_reporters()
    if not use_cache:
        return build_application_dependencies(source_reporters=source_reporters, use_cache=False)
    cache = AnalysisCache(max_entries=8, max_bytes=16 * 1024 * 1024)
    sealed = SealedSourceStore(max_entries=8, max_bytes=4 * 1024 * 1024)
    sessions = SourceSessionStore(max_entries=64)
    return build_application_dependencies(
        source_reporters=source_reporters,
        analysis_cache=cache,
        sealed_source_store=sealed,
        source_session_store=sessions,
        session_coordinator=SourceSessionCoordinator(
            analysis_cache=cache,
            sealed_source_store=sealed,
            source_session_store=sessions,
        ),
    )


def test_cold_analysis_runs_pipeline_once_and_warm_reuse_runs_zero_times():
    deps = _deps(use_cache=True)
    intake = SourceIntakeService(deps)
    preview = SourcePreviewService(deps)
    analysis_svc = SourceAnalysisService(deps)
    export_svc = SourceExportService(deps)
    raw = SAMPLE.encode("utf-8")
    stages = ("parse_fortigate_config", "extract_fortigate_config", "build_derived_views", "validate_config")

    with ExitStack() as stack:
        spies = {name: stack.enter_context(patch.object(source_report, name, wraps=getattr(source_report, name))) for name in stages}

        cold = intake.analyze(SourceInput(vendor="fortigate", raw_bytes=raw, filename="fg.conf", session_id="s1", use_cache=True))
        assert cold.cache_hit is False
        assert {k: v.call_count for k, v in spies.items()} == {k: 1 for k in stages}

        warm = intake.analyze(SourceInput(vendor="fortigate", raw_bytes=raw, filename="fg.conf", session_id="s1", use_cache=True))
        assert warm.cache_hit is True
        restored = intake.analyze(SourceInput(vendor="fortigate", source_digest=cold.source_digest, session_id="s1", use_cache=True))
        assert restored.cache_hit is True

        preview.build_preview(warm, defer_details=True)
        preview.build_section(warm, "addresses")
        preview.build_section(warm, "policies")
        preview.build_section_page(warm, "addresses", {"offset": 0, "limit": 50, "search": "10.0"})
        analysis_svc.analyze_objects(warm, "duplicates")
        analysis_svc.analyze_objects(warm, "usage")
        analysis_svc.search_where_used(warm, "lan-net")
        export_svc.export_excel(warm, profile=ExcelExportProfile.FAST)
        export_svc.export_excel(warm, profile=ExcelExportProfile.FULL)

        assert {k: v.call_count for k, v in spies.items()} == {k: 1 for k in stages}


def test_uncached_intake_uses_single_reporter_path():
    deps = _deps(use_cache=False)
    intake = SourceIntakeService(deps)
    raw = SAMPLE.encode("utf-8")
    with patch.object(source_report, "parse_fortigate_config", wraps=source_report.parse_fortigate_config) as spy:
        first = intake.analyze(SourceInput(vendor="fortigate", raw_bytes=raw, filename="fg.conf", use_cache=False))
        second = intake.analyze(SourceInput(vendor="fortigate", raw_bytes=raw, filename="fg.conf", use_cache=False))
    assert first.cache_hit is False
    assert second.cache_hit is False
    assert first.source_digest == second.source_digest
    assert spy.call_count == 2
