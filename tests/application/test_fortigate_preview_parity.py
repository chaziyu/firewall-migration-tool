"""Parity tests for FortiGate deferred preview counts, sections, and paging."""

from __future__ import annotations

import pytest

from fwmigrate.application.contracts import SourceInput
from fwmigrate.application.dependencies import build_application_dependencies
from fwmigrate.application.errors import ValidationError
from fwmigrate.application.source.intake import SourceIntakeService
from fwmigrate.application.source.preview import SourcePreviewService
from fwmigrate.application.source.session import SourceSessionCoordinator
from fwmigrate.infrastructure.cache import AnalysisCache, SealedSourceStore, SourceSessionStore
from fwmigrate.source_reporting import source_reporters
from fwmigrate.source_reporting.builtin import register_builtin_source_reporters

SAMPLE = b"""#config-version=FGT60F-7.4.3-FW-build2573-240201:opmode=0:vdom=0
config firewall address
    edit "lan-net"
        set subnet 10.1.0.0 255.255.255.0
    next
    edit "dmz-net"
        set subnet 172.16.0.0 255.255.255.0
    next
end
config firewall addrgrp
    edit "internal-grps"
        set member "lan-net"
    next
end
config firewall policy
    edit 1
        set name "allow-lan"
        set srcintf "port1"
        set dstintf "port2"
        set srcaddr "internal-grps"
        set dstaddr "dmz-net"
        set action accept
        set schedule "always"
        set service "ALL"
    next
end
"""


def _services():
    register_builtin_source_reporters()
    cache = AnalysisCache(max_entries=8, max_bytes=16 * 1024 * 1024)
    sealed = SealedSourceStore(max_entries=8, max_bytes=4 * 1024 * 1024)
    sessions = SourceSessionStore(max_entries=64)
    deps = build_application_dependencies(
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
    return SourceIntakeService(deps), SourcePreviewService(deps)


def test_deferred_counts_and_section_paging_match_full_preview():
    intake, preview = _services()
    entry = intake.analyze(SourceInput(vendor="fortigate", raw_bytes=SAMPLE, filename="p.conf", session_id="s-prev", use_cache=True))

    full = preview.build_preview(entry, defer_details=False)
    deferred = preview.build_preview(entry, defer_details=True)

    assert deferred["deferred_sections"]["addresses"] == len(full["sections"]["addresses"])
    assert deferred["deferred_sections"]["address_groups"] == len(full["sections"]["address_groups"])
    assert deferred["deferred_sections"]["policies"] == len(full["sections"]["policies"])
    assert deferred["deferred_sections"]["source_inventory"] == len(full["sections"]["source_inventory"])

    page = preview.build_section_page(entry, "addresses", {"offset": 0, "limit": 1, "search": ""})
    assert page["total"] == 2
    assert page["total_unfiltered"] == 2
    assert len(page["rows"]) == 1
    assert page["next_offset"] == 1

    filtered = preview.build_section_page(entry, "addresses", {"offset": 0, "limit": 10, "search": "172.16"})
    assert filtered["total"] == 1
    assert filtered["total_unfiltered"] == 2
    assert filtered["rows"][0]["name"] == "dmz-net"
    assert filtered["next_offset"] is None

    with pytest.raises(ValidationError):
        preview.build_section_page(entry, "addresses", {"offset": 0, "limit": 501, "search": ""})
    with pytest.raises(ValidationError):
        preview.build_section_page(entry, "addresses", {"offset": 0, "limit": 10, "search": "x" * 257})
