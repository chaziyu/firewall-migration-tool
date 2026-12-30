"""Security and lifecycle tests for SourceSessionCoordinator provenance isolation."""

from __future__ import annotations

import pytest

from fwmigrate.application.contracts import SourceInput
from fwmigrate.application.dependencies import build_application_dependencies
from fwmigrate.application.errors import SourceCacheExpired
from fwmigrate.application.source.intake import SourceIntakeService
from fwmigrate.application.source.session import SourceSessionCoordinator
from fwmigrate.infrastructure.cache import AnalysisCache, SealedSourceStore, SourceSessionStore
from fwmigrate.source_reporting import source_reporters
from fwmigrate.source_reporting.builtin import register_builtin_source_reporters

SAMPLE = b"""#config-version=FGT60F-7.4.3-FW-build2573-240201:opmode=0:vdom=0
config system global
    set hostname "fw-prov"
end
"""


def _make_stack(clock=None):
    register_builtin_source_reporters()
    kwargs = {"clock": clock} if clock is not None else {}
    cache = AnalysisCache(max_entries=8, max_bytes=16 * 1024 * 1024, ttl_seconds=60, **kwargs)
    sealed = SealedSourceStore(max_entries=8, max_bytes=4 * 1024 * 1024, ttl_seconds=60, **kwargs)
    sessions = SourceSessionStore(max_entries=64, ttl_seconds=60, **kwargs)
    coordinator = SourceSessionCoordinator(
        analysis_cache=cache,
        sealed_source_store=sealed,
        source_session_store=sessions,
    )
    deps = build_application_dependencies(
        source_reporters=source_reporters,
        analysis_cache=cache,
        sealed_source_store=sealed,
        source_session_store=sessions,
        session_coordinator=coordinator,
    )
    return deps, coordinator, cache, sealed, sessions


def test_two_sessions_share_core_analysis_but_isolate_provenance():
    deps, coordinator, _, _, _ = _make_stack()
    intake = SourceIntakeService(deps)

    a = intake.analyze(SourceInput(vendor="fortigate", raw_bytes=SAMPLE, filename="site-a.conf", session_id="sess-a", use_cache=True))
    b = intake.analyze(SourceInput(vendor="fortigate", raw_bytes=SAMPLE, filename="site-b.conf", session_id="sess-b", use_cache=True))

    assert a.source_digest == b.source_digest
    assert a.analysis is b.analysis
    assert a.cache_hit is False
    assert b.cache_hit is True
    assert a.evidence_id != b.evidence_id
    assert a.source_name == "site-a.conf"
    assert b.source_name == "site-b.conf"

    # Digest alone does not grant access to an unrelated session.
    with pytest.raises(SourceCacheExpired):
        intake.analyze(SourceInput(vendor="fortigate", source_digest=a.source_digest, session_id="sess-c", use_cache=True))

    # Session A cannot use session B's evidence_id.
    with pytest.raises(SourceCacheExpired):
        intake.analyze(SourceInput(vendor="fortigate", source_digest=a.source_digest, evidence_id=b.evidence_id, session_id="sess-a", use_cache=True))

    # Resetting session A keeps session B's shared entry alive.
    coordinator.reset_session("sess-a")
    with pytest.raises(SourceCacheExpired):
        intake.analyze(SourceInput(vendor="fortigate", source_digest=a.source_digest, session_id="sess-a", use_cache=True))
    b_again = intake.analyze(SourceInput(vendor="fortigate", source_digest=b.source_digest, session_id="sess-b", use_cache=True))
    assert b_again.source_name == "site-b.conf"
    assert b_again.cache_hit is True

    # Resetting the last owning session evicts the orphaned entry.
    coordinator.reset_session("sess-b")
    stats = coordinator.stats()
    assert stats["analysis_entries"] == 0
    assert stats["source_entries"] == 0


def test_ttl_expiry_and_loader_failure_do_not_poison_cache():
    now = [100.0]
    deps, coordinator, _, _, _ = _make_stack(clock=lambda: now[0])
    intake = SourceIntakeService(deps)

    entry = intake.analyze(SourceInput(vendor="fortigate", raw_bytes=SAMPLE, filename="ttl.conf", session_id="sess-ttl", use_cache=True))
    now[0] += 120.0
    with pytest.raises(SourceCacheExpired):
        intake.analyze(SourceInput(vendor="fortigate", source_digest=entry.source_digest, session_id="sess-ttl", use_cache=True))

    # Loader error must not cache a partial/invalid entry.
    def boom():
        raise RuntimeError("boom")

    coordinator.register("sess-err", "fortigate", "f" * 64, source_name="err.conf")
    with pytest.raises(RuntimeError, match="boom"):
        coordinator.get_or_load_analysis("fortigate", "f" * 64, boom, session_id="sess-err")
    assert coordinator.stats()["load_errors"] == 1
    assert coordinator.analysis_cache.has_valid("fortigate", "f" * 64) is False
