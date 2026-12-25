"""Tests for transport-independent application services without Flask context."""

from __future__ import annotations

from fwmigrate.application.contracts import SourceInput
from fwmigrate.application.dependencies import ApplicationDependencies
from fwmigrate.application.diagnostics import DiagnosticsService
from fwmigrate.application.errors import SourceCacheExpired, ValidationError
from fwmigrate.application.migration.design import MigrationDesignService
from fwmigrate.application.portable_cli import PortableCliService
from fwmigrate.application.sanitizer import SanitizerService
from fwmigrate.application.simulators import SimulatorsService
from fwmigrate.application.source.analysis import SourceAnalysisService
from fwmigrate.application.source.export import SourceExportService
from fwmigrate.application.source.intake import SourceIntakeService, detect_source_vendor
from fwmigrate.application.source.preview import SourcePreviewService
from fwmigrate.conversion.builtin import (
    register_builtin_migration_planners,
    register_builtin_migration_workflows,
)
from fwmigrate.conversion.workflow_registry import migration_workflows
from fwmigrate.source_reporting import source_reporters
from fwmigrate.source_reporting.builtin import register_builtin_source_reporters
from fwmigrate.infrastructure.cache import AnalysisCache, SealedSourceStore, SourceSessionStore

register_builtin_source_reporters()
register_builtin_migration_planners()
register_builtin_migration_workflows()

_FG_SAMPLE = b"""#config-version=FG60F-7.4.3-FW-build2573-240201:opmode=0:vdom=0
config system global
    set hostname "fw-app-test"
end
config system interface
    edit "port1"
        set ip 10.10.10.1 255.255.255.0
        set allowaccess ping https ssh
    next
end
config firewall address
    edit "web-srv"
        set subnet 10.10.10.50 255.255.255.255
    next
end
config firewall policy
    edit 1
        set name "allow-web"
        set srcintf "port1"
        set dstintf "port1"
        set srcaddr "all"
        set dstaddr "web-srv"
        set action accept
        set schedule "always"
        set service "HTTPS"
    next
end
"""


def _deps(*, with_cache: bool = True) -> ApplicationDependencies:
    return ApplicationDependencies(
        source_reporters=source_reporters,
        migration_workflows=migration_workflows,
        analysis_cache=AnalysisCache(max_entries=8, max_bytes=10_000_000, ttl_seconds=60) if with_cache else None,
        sealed_source_store=SealedSourceStore(max_entries=8, max_bytes=10_000_000, ttl_seconds=60) if with_cache else None,
        source_session_store=SourceSessionStore(ttl_seconds=60) if with_cache else None,
    )


def test_source_intake_preview_export_and_cache_without_flask():
    deps = _deps(with_cache=True)
    intake = SourceIntakeService(deps)

    assert detect_source_vendor(_FG_SAMPLE.decode("utf-8"), "fw.conf") == "fortigate"

    entry = intake.analyze(
        SourceInput(
            vendor="fortigate",
            raw_bytes=_FG_SAMPLE,
            filename="fw.conf",
            session_id="sess-1",
            use_cache=True,
        )
    )
    assert entry.source_vendor == "fortigate"
    assert len(entry.source_digest) == 64

    # Subsequent lookup by digest hits cache for the same session
    cached = intake.analyze(
        SourceInput(
            vendor="fortigate",
            source_digest=entry.source_digest,
            session_id="sess-1",
            use_cache=True,
        )
    )
    assert cached.cache_hit is True

    # Different session cannot access the cached digest
    try:
        intake.analyze(
            SourceInput(
                vendor="fortigate",
                source_digest=entry.source_digest,
                session_id="other-sess",
                use_cache=True,
            )
        )
        raise AssertionError("Expected SourceCacheExpired")
    except SourceCacheExpired:
        pass

    preview = SourcePreviewService(deps).build_preview(entry)
    assert preview["success"] is True
    assert preview["source_digest"] == entry.source_digest

    artifact = SourceExportService(deps).export_excel(entry)
    assert artifact.filename.endswith("_FortiGate_FAST.xlsx")
    assert artifact.content[:2] == b"PK"


def test_diagnostics_simulators_sanitizer_and_portable_cli_without_flask():
    deps = _deps(with_cache=False)
    entry = SourceIntakeService(deps).analyze(
        SourceInput(vendor="fortigate", raw_bytes=_FG_SAMPLE, filename="fw.conf")
    )

    audit = DiagnosticsService().run_security_audit(entry)
    assert audit["success"] is True

    pm = DiagnosticsService().evaluate_pm_lookup(entry)
    assert pm["vendor"] == "fortigate"
    assert pm["summary"]["total"] > 0

    pm_xlsx = DiagnosticsService().export_pm_lookup_excel(entry)
    assert pm_xlsx.content[:2] == b"PK"

    policy = SimulatorsService(deps).policy_lookup(
        entry,
        {"src_addr": "10.10.10.2", "dst_addr": "10.10.10.50", "protocol": "TCP"},
    )
    assert policy["success"] is True

    sanitized = SanitizerService(deps).sanitize(raw_bytes=_FG_SAMPLE, filename="fw.conf")
    assert sanitized["success"] is True
    assert sanitized["vendor"] == "fortigate"

    portable = PortableCliService(deps).generate(raw_bytes=_FG_SAMPLE, filename="fw.conf")
    assert portable["success"] is True
    assert portable["output_filename"] == "fw_portable.cli"

    pairs = MigrationDesignService(deps).list_pairs()
    assert len(pairs) > 0

    try:
        SourceAnalysisService(deps).evaluate_lifecycle("unknown")
        raise AssertionError("Expected ValidationError")
    except ValidationError:
        pass


def test_source_workbook_filename_is_profile_specific_and_safe():
    from fwmigrate.application.source.export import source_workbook_filename
    from fwmigrate.source_reporting import ExcelExportProfile

    assert source_workbook_filename("C:/backup/FMC Backup.tar.gz", "cisco_ftd", ExcelExportProfile.FULL) == "FMC_Backup_Cisco-FMC_FULL.xlsx"
    assert source_workbook_filename(None, "palo_alto", ExcelExportProfile.FAST) == "Configuration_PAN-OS_FAST.xlsx"
