"""Tests for SourceSessionCoordinator and unified collection/snapshot intake."""

from __future__ import annotations

import json
import threading

import pytest

from fwmigrate.application.collection.snapshot import SnapshotImportService
from fwmigrate.application.contracts import SourceInput
from fwmigrate.application.dependencies import ApplicationDependencies
from fwmigrate.application.errors import SourceCacheExpired
from fwmigrate.application.source.intake import SourceIntakeService, compute_source_digest
from fwmigrate.application.source.session import SourceSessionCoordinator, analysis_cache_key
from fwmigrate.collection import source_collectors
from fwmigrate.collection.snapshot import FORMAT
from fwmigrate.conversion import migration_planners
from fwmigrate.conversion.workflow_registry import migration_workflows
from fwmigrate.infrastructure.cache import AnalysisCache, SealedSourceStore, SourceSessionStore
from fwmigrate.source_reporting import source_reporters
from fwmigrate.source_reporting.builtin import register_builtin_source_reporters

register_builtin_source_reporters()


def _make_coordinator(*, max_entries: int = 8, max_concurrent_loads: int | None = None) -> SourceSessionCoordinator:
    return SourceSessionCoordinator(
        analysis_cache=AnalysisCache(
            max_entries=max_entries,
            max_bytes=10_000_000,
            ttl_seconds=60.0,
            max_concurrent_loads=max_concurrent_loads,
        ),
        sealed_source_store=SealedSourceStore(max_entries=max_entries, max_bytes=10_000_000, ttl_seconds=60.0),
        source_session_store=SourceSessionStore(ttl_seconds=60.0),
    )


def _deps(coordinator: SourceSessionCoordinator) -> ApplicationDependencies:
    return ApplicationDependencies(
        source_reporters=source_reporters,
        source_collectors=source_collectors,
        migration_planners=migration_planners,
        migration_workflows=migration_workflows,
        analysis_cache=coordinator.analysis_cache,
        sealed_source_store=coordinator.sealed_source_store,
        source_session_store=coordinator.source_session_store,
        session_coordinator=coordinator,
    )


def test_session_coordinator_isolates_sessions_and_evicts_orphans_on_reset():
    coord = _make_coordinator()
    text_a = "config system global\n    set hostname FG-A\nend\n"
    text_b = "config system global\n    set hostname FG-B\nend\n"
    digest_a = compute_source_digest(text_a, "fortigate")
    digest_b = compute_source_digest(text_b, "fortigate")

    coord.store_analysis("fortigate", digest_a, {"id": "a"}, text_a.encode("utf-8"), session_id="sess-1", source_name="a.conf")
    coord.store_analysis("fortigate", digest_b, {"id": "b"}, text_b.encode("utf-8"), session_id="sess-1", source_name="b.conf")
    # sess-2 also owns digest_b
    coord.register("sess-2", "fortigate", digest_b, source_name="b.conf")

    assert coord.authorize("sess-1", "fortigate", digest_a)
    assert not coord.authorize("sess-2", "fortigate", digest_a)

    # Resetting sess-1 evicts digest_a (orphaned) but keeps digest_b (still owned by sess-2)
    coord.reset_session("sess-1")
    assert not coord.authorize("sess-1", "fortigate", digest_a)
    assert coord.analysis_cache.get("fortigate", digest_a) is None
    assert coord.sealed_source_store.get_text("fortigate", digest_a) is None

    assert coord.authorize("sess-2", "fortigate", digest_b)
    assert coord.analysis_cache.get("fortigate", digest_b) == {"id": "b"}

    stats = coord.stats()
    assert stats["session_rejections"] >= 1


def test_session_coordinator_preserves_provenance_and_tracks_restoration():
    coord = _make_coordinator()
    intake = SourceIntakeService(_deps(coord))
    sample = "config system global\n    set hostname FG-PROV\nend\n"

    first = intake.analyze(
        SourceInput(
            vendor="fortigate",
            evidence={"vendor": "fortigate", "source_text": sample, "source_name": "fg.conf"},
            session_id="sess-1",
            use_cache=True,
        )
    )
    assert first.cache_hit is False

    # Evict analysis cache only -> force restoration from sealed source store
    coord.analysis_cache.evict("fortigate", first.source_digest)
    restored = intake.analyze(
        SourceInput(
            vendor="fortigate",
            source_digest=first.source_digest,
            session_id="sess-1",
            use_cache=True,
        )
    )
    assert restored.source_name == "fg.conf"
    assert restored.cache_hit is False
    assert coord.stats()["restorations"] == 1

    # Next digest call hits analysis cache
    hit = intake.analyze(
        SourceInput(
            vendor="fortigate",
            source_digest=first.source_digest,
            session_id="sess-1",
            use_cache=True,
        )
    )
    assert hit.cache_hit is True
    assert hit.source_name == "fg.conf"


def test_snapshot_import_reuses_cached_analysis_and_keeps_asa_uncached(monkeypatch):
    coord = _make_coordinator()
    service = SnapshotImportService(_deps(coord))
    fg_text = "config system global\n    set hostname FG-SNAP\nend\n"
    fg_snapshot = json.dumps(
        {
            "format": FORMAT,
            "vendor_id": "fortigate",
            "collection_method": "ssh",
            "status": "SUCCESS",
            "source_text": fg_text,
            "source_name": "fg-snap.json",
            "parts": [{"name": "config", "status": "SUCCESS", "complete": True}],
            "warnings": [],
        }
    ).encode("utf-8")

    reporter = source_reporters.get("fortigate")
    original = reporter.analyze_source
    calls = 0

    def counting_analyze(text, **opts):
        nonlocal calls
        calls += 1
        return original(text, **opts)

    monkeypatch.setattr(reporter, "analyze_source", counting_analyze)
    first = service.import_snapshot(fg_snapshot, session_id="sess-1")
    second = service.import_snapshot(fg_snapshot, session_id="sess-1")
    assert first["source_digest"] == second["source_digest"]
    assert calls == 1

    # Cisco ASA snapshot must remain uncached
    asa_snapshot = json.dumps(
        {
            "format": FORMAT,
            "vendor_id": "cisco_asa",
            "collection_method": "ssh",
            "status": "SUCCESS",
            "source_text": "ASA Version 9.16\nhostname ASA-SNAP\n",
            "source_name": "asa-snap.json",
            "parts": [{"name": "running-config", "status": "SUCCESS", "complete": True}],
            "warnings": [],
        }
    ).encode("utf-8")
    asa_result = service.import_snapshot(asa_snapshot, session_id="sess-1")
    assert coord.analysis_cache.get("cisco_asa", asa_result["source_digest"]) is None
    with pytest.raises(SourceCacheExpired):
        SourceIntakeService(_deps(coord)).analyze(
            SourceInput(vendor="cisco_asa", source_digest=asa_result["source_digest"], session_id="sess-1", use_cache=True)
        )


def test_analysis_cache_key_distinguishes_options():
    k1 = analysis_cache_key("fortigate", "abc", None)
    k2 = analysis_cache_key("fortigate", "abc", {"vdom": "root"})
    k3 = analysis_cache_key("fortigate", "abc", {"vdom": "dmz"})
    assert k1 != k2 != k3
    assert k1 == ("fortigate", "abc")


def test_clear_all_prevents_inflight_load_from_publishing_stale_entry():
    coord = _make_coordinator()
    started = threading.Event()
    release = threading.Event()
    result_holder: list[object] = []

    def slow_load():
        started.set()
        release.wait(timeout=2.0)
        return {"stale": True}

    t = threading.Thread(target=lambda: result_holder.append(coord.get_or_load_analysis("fortigate", "d1", slow_load)))
    t.start()
    assert started.wait(timeout=2.0)
    coord.clear_all()
    release.set()
    t.join(timeout=2.0)

    assert len(result_holder) == 1
    assert coord.analysis_cache.get("fortigate", "d1") is None
