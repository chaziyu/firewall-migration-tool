"""Tests for SourceSessionCoordinator and unified collection/snapshot intake."""

from __future__ import annotations

import json
import threading

import pytest

from fwmigrate.application.collection.snapshot import SnapshotImportService
from fwmigrate.application.contracts import SourceInput
from fwmigrate.application.dependencies import ApplicationDependencies
from fwmigrate.application.errors import SourceCacheExpired, ValidationError
from fwmigrate.application.migration.design import require_complete_collection
from fwmigrate.application.source.intake import SourceIntakeService, compute_source_digest
from fwmigrate.application.source.session import SourceSessionCoordinator, analysis_cache_key
from fwmigrate.collection import CollectionStatus, source_collectors
from fwmigrate.collection.contracts import CollectedSource, CollectionPart
from fwmigrate.collection.snapshot import FORMAT, make_snapshot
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


def test_cross_session_provenance_isolation_with_identical_config_and_shared_cache():
    coord = _make_coordinator()
    intake = SourceIntakeService(_deps(coord))
    sample = "config system global\n    set hostname FG-SHARED\nend\n"

    complete_snap = make_snapshot(
        CollectedSource(
            "fortigate",
            sample,
            "fg-complete.json",
            "ssh",
            status=CollectionStatus.SUCCESS,
            parts=(CollectionPart("config", "SUCCESS", True, 1),),
        )
    )
    partial_snap = make_snapshot(
        CollectedSource(
            "fortigate",
            sample,
            "fg-partial.json",
            "ssh",
            status=CollectionStatus.PARTIAL,
            parts=(CollectionPart("config", "PARTIAL", False, 1),),
        )
    )

    res_a = intake.analyze(SourceInput(vendor="fortigate", evidence=complete_snap, session_id="sess-a", use_cache=True))
    res_b = intake.analyze(SourceInput(vendor="fortigate", evidence=partial_snap, session_id="sess-b", use_cache=True))

    assert res_a.source_digest == res_b.source_digest
    assert res_a.cache_hit is False
    assert res_b.cache_hit is True
    assert res_b.analysis is res_a.analysis

    # Cache hit lookup preserves per-session provenance and enforcement
    hit_a = intake.analyze(SourceInput(vendor="fortigate", source_digest=res_a.source_digest, session_id="sess-a", use_cache=True))
    hit_b = intake.analyze(SourceInput(vendor="fortigate", source_digest=res_b.source_digest, session_id="sess-b", use_cache=True))
    assert hit_a.source_name == "fg-complete.json"
    assert hit_a.collection_status == CollectionStatus.SUCCESS
    assert hit_b.source_name == "fg-partial.json"
    assert hit_b.collection_status == CollectionStatus.PARTIAL
    require_complete_collection(hit_a)
    with pytest.raises(ValidationError, match="complete live collection"):
        require_complete_collection(hit_b)

    # Evict analysis cache only -> force sealed-source restoration for both sessions
    coord.analysis_cache.evict("fortigate", res_a.source_digest)
    restored_b = intake.analyze(SourceInput(vendor="fortigate", source_digest=res_b.source_digest, session_id="sess-b", use_cache=True))
    restored_a = intake.analyze(SourceInput(vendor="fortigate", source_digest=res_a.source_digest, session_id="sess-a", use_cache=True))
    assert restored_b.source_name == "fg-partial.json"
    assert restored_b.collection_status == CollectionStatus.PARTIAL
    assert restored_a.source_name == "fg-complete.json"
    assert restored_a.collection_status == CollectionStatus.SUCCESS
    with pytest.raises(ValidationError, match="complete live collection"):
        require_complete_collection(restored_b)
    require_complete_collection(restored_a)

    # Resetting sess-a drops sess-a provenance/auth without affecting sess-b or shared stores
    coord.reset_session("sess-a")
    assert coord.get_provenance("fortigate", res_a.source_digest, session_id="sess-a") is None
    with pytest.raises(SourceCacheExpired):
        intake.analyze(SourceInput(vendor="fortigate", source_digest=res_a.source_digest, session_id="sess-a", use_cache=True))
    still_b = intake.analyze(SourceInput(vendor="fortigate", source_digest=res_b.source_digest, session_id="sess-b", use_cache=True))
    assert still_b.source_name == "fg-partial.json"
    assert still_b.collection_status == CollectionStatus.PARTIAL


def test_same_session_preserves_distinct_evidence_without_inheriting_status():
    coord = _make_coordinator()
    intake = SourceIntakeService(_deps(coord))
    sample = "config system global\n    set hostname FG-SAME-SESS\nend\n"

    complete_snap = make_snapshot(
        CollectedSource(
            "fortigate",
            sample,
            "complete.json",
            "ssh",
            status=CollectionStatus.SUCCESS,
            parts=(CollectionPart("config", "SUCCESS", True, 1),),
        )
    )
    partial_snap = make_snapshot(
        CollectedSource(
            "fortigate",
            sample,
            "partial.json",
            "ssh",
            status=CollectionStatus.PARTIAL,
            parts=(CollectionPart("config", "PARTIAL", False, 1),),
        )
    )

    first = intake.analyze(SourceInput(vendor="fortigate", evidence=complete_snap, session_id="sess-1", use_cache=True))
    second = intake.analyze(SourceInput(vendor="fortigate", evidence=partial_snap, session_id="sess-1", use_cache=True))
    third = intake.analyze(
        SourceInput(vendor="fortigate", raw_bytes=sample.encode("utf-8"), filename="manual.conf", session_id="sess-1", use_cache=True)
    )

    assert first.evidence_id and second.evidence_id and third.evidence_id
    assert len({first.evidence_id, second.evidence_id, third.evidence_id}) == 3

    by_id_first = intake.analyze(
        SourceInput(vendor="fortigate", source_digest=first.source_digest, session_id="sess-1", evidence_id=first.evidence_id, use_cache=True)
    )
    by_id_second = intake.analyze(
        SourceInput(vendor="fortigate", source_digest=first.source_digest, session_id="sess-1", evidence_id=second.evidence_id, use_cache=True)
    )
    by_id_third = intake.analyze(
        SourceInput(vendor="fortigate", source_digest=first.source_digest, session_id="sess-1", evidence_id=third.evidence_id, use_cache=True)
    )

    assert by_id_first.source_name == "complete.json"
    assert by_id_first.collection_status == CollectionStatus.SUCCESS
    assert by_id_second.source_name == "partial.json"
    assert by_id_second.collection_status == CollectionStatus.PARTIAL
    assert by_id_third.source_name == "manual.conf"
    assert by_id_third.collection_status is None

    require_complete_collection(by_id_first)
    with pytest.raises(ValidationError):
        require_complete_collection(by_id_second)
    require_complete_collection(by_id_third)

    # Unknown evidence_id fails closed
    with pytest.raises(SourceCacheExpired):
        intake.analyze(
            SourceInput(vendor="fortigate", source_digest=first.source_digest, session_id="sess-1", evidence_id="nonexistent", use_cache=True)
        )


def test_require_complete_collection_fails_closed_when_metadata_missing():
    from types import SimpleNamespace

    # Snapshot missing collection_status
    with pytest.raises(ValidationError, match="collection status is missing"):
        require_complete_collection(
            SimpleNamespace(
                collection_status=None,
                evidence={"format": FORMAT, "status": "SUCCESS", "parts": []},
            )
        )
    # Snapshot missing parts
    with pytest.raises(ValidationError, match="parts metadata is missing"):
        require_complete_collection(
            SimpleNamespace(
                collection_status=CollectionStatus.SUCCESS,
                evidence={"format": FORMAT, "status": "SUCCESS"},
            )
        )
    # Live collection status present without evidence dict
    with pytest.raises(ValidationError, match="complete collection evidence metadata"):
        require_complete_collection(
            SimpleNamespace(collection_status=CollectionStatus.SUCCESS, evidence=None)
        )


def test_provenance_expiration_eviction_and_variant_bounds():
    now = [100.0]
    coord = SourceSessionCoordinator(
        analysis_cache=AnalysisCache(max_entries=16, max_bytes=10_000_000, ttl_seconds=10.0, clock=lambda: now[0]),
        sealed_source_store=SealedSourceStore(max_entries=16, max_bytes=10_000_000, ttl_seconds=10.0, clock=lambda: now[0]),
        source_session_store=SourceSessionStore(ttl_seconds=10.0, clock=lambda: now[0]),
        max_metadata_entries=2,
        max_variants_per_source=2,
    )

    coord.store_analysis(
        "fortigate",
        "d1",
        {"id": 1},
        b"cfg1",
        session_id="sess-1",
        source_name="p1.json",
        collection_status=CollectionStatus.PARTIAL,
        evidence_metadata={"format": FORMAT, "status": "PARTIAL", "parts": []},
        analysis_options={"opt": 1},
    )
    coord.store_analysis(
        "fortigate",
        "d2",
        {"id": 2},
        b"cfg2",
        session_id="sess-1",
        source_name="p2.json",
        collection_status=CollectionStatus.SUCCESS,
        analysis_options={"opt": 2},
    )
    # Adding a 3rd provenance evicts oldest (d1) and revokes its session authorization so d1 cannot bypass metadata checks
    coord.store_analysis(
        "fortigate",
        "d3",
        {"id": 3},
        b"cfg3",
        session_id="sess-1",
        source_name="p3.json",
        collection_status=CollectionStatus.SUCCESS,
        analysis_options={"opt": 3},
    )
    assert coord.get_provenance("fortigate", "d1", session_id="sess-1") is None
    with pytest.raises(SourceCacheExpired):
        coord.resolve_by_digest("sess-1", "fortigate", "d1", lambda _txt: {})
    assert len(coord._variant_keys) <= 2

    # TTL expiration also expires provenance
    assert coord.get_provenance("fortigate", "d2", session_id="sess-1") is not None
    now[0] = 115.0
    assert coord.get_provenance("fortigate", "d2", session_id="sess-1") is None
    with pytest.raises(SourceCacheExpired):
        coord.resolve_by_digest("sess-1", "fortigate", "d2", lambda _txt: {})


def test_concurrent_session_reset_during_registration_and_analysis():
    coord = _make_coordinator()
    started = threading.Event()
    release = threading.Event()
    sample = "config system global\n    set hostname FG-RACE\nend\n"
    digest = compute_source_digest(sample, "fortigate")

    coord.store_source_bytes("fortigate", digest, sample.encode("utf-8"), session_id="sess-race", source_name="race.conf")

    def slow_analyze():
        started.set()
        release.wait(timeout=2.0)
        return {"race": True}

    t = threading.Thread(
        target=lambda: coord.get_or_load_analysis("fortigate", digest, slow_analyze, session_id="sess-race")
    )
    t.start()
    assert started.wait(timeout=2.0)
    coord.reset_session("sess-race")
    release.set()
    t.join(timeout=2.0)

    assert coord.authorize("sess-race", "fortigate", digest) is False
    assert coord.get_provenance("fortigate", digest, session_id="sess-race") is None
    assert coord.analysis_cache.get("fortigate", digest) is None
    assert coord.sealed_source_store.get_text("fortigate", digest) is None
