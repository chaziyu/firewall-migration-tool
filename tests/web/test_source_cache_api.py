import io

import pytest
from flask import session

from fwmigrate.collection.contracts import CollectedSource, CollectionPart, CollectionStatus
from fwmigrate.collection.snapshot import make_snapshot
from fwmigrate.infrastructure.cache import AnalysisCache, SealedSourceStore
from fwmigrate.source_reporting.metrics import SourceReportMetrics
from fwmigrate.web import create_app, source_reporters
from fwmigrate.web_support.request_source import (
    RequestSource,
    SourceCacheExpiredError,
    _clone_preview,
    _source_session_id,
    analyze_request_source,
    cache_source_analysis,
    cached_migration_review,
    compute_source_digest,
)


def test_collected_source_analysis_can_be_reused_by_digest_but_asa_stays_uncached():
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    cache = AnalysisCache()
    sealed = SealedSourceStore()
    app.extensions["analysis_cache"] = cache
    app.extensions["sealed_source_store"] = sealed
    text = "config system global\nend\n"
    digest = compute_source_digest(text, "fortigate")
    analysis = {"analysis": "reused"}
    with app.test_request_context("/api/test", method="POST", json={}):
        source_session = _source_session_id()
        cache_source_analysis("fortigate", digest, analysis, text)
    assert cache.get("fortigate", digest) is analysis
    assert sealed.get_text("fortigate", digest) == text
    with app.test_request_context("/api/test", method="POST", json={"source_digest": digest}):
        session["_fwmigrate_source_session"] = source_session
        assert analyze_request_source({"source_digest": digest}, "fortigate").analysis is analysis

    asa_digest = compute_source_digest(text, "cisco_asa", collection_snapshot=True)
    with app.app_context():
        cache_source_analysis("cisco_asa", asa_digest, analysis, text)
    assert cache.get("cisco_asa", asa_digest) is None
    assert sealed.get_text("cisco_asa", asa_digest) is None


def test_analyze_request_source_uses_app_cache_only_when_requested(monkeypatch):
    app = create_app({"TESTING": True, "WEB_MODE": "local"})

    reporter = source_reporters.get("fortigate")
    original = reporter.analyze_source
    calls = []

    def counting_analyze(source, **options):
        calls.append(source)
        return original(source, **options)

    monkeypatch.setattr(reporter, "analyze_source", counting_analyze)
    sample = "config system global\n    set hostname FG-CACHE-TEST\nend\n"

    with app.test_request_context("/api/test", method="POST", data={"file": (io.BytesIO(sample.encode()), "fg.conf")}):
        first = analyze_request_source({}, "fortigate", use_cache=True)
    with app.test_request_context("/api/test", method="POST", data={"file": (io.BytesIO(sample.encode()), "fg.conf")}):
        second = analyze_request_source({}, "fortigate", use_cache=True)
    with app.test_request_context("/api/test", method="POST", data={"file": (io.BytesIO(sample.encode()), "fg.conf")}):
        third = analyze_request_source({}, "fortigate", use_cache=False)

    assert first.analysis is second.analysis
    assert third.analysis is not first.analysis
    assert len(calls) == 2


def test_metrics_do_not_bypass_requested_analysis_cache(monkeypatch):
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    reporter = source_reporters.get("fortigate")
    original = reporter.analyze_source
    calls = []

    def counting_analyze(source, **options):
        calls.append(source)
        return original(source, **options)

    monkeypatch.setattr(reporter, "analyze_source", counting_analyze)
    sample = "config system global\n    set hostname FG-METRICS-CACHE\nend\n"
    first_metrics, second_metrics = SourceReportMetrics(), SourceReportMetrics()
    with app.test_request_context("/api/test", method="POST", data={"file": (io.BytesIO(sample.encode()), "fg.conf")}):
        analyze_request_source({}, "fortigate", metrics=first_metrics, use_cache=True)
    with app.test_request_context("/api/test", method="POST", data={"file": (io.BytesIO(sample.encode()), "fg.conf")}):
        analyze_request_source({}, "fortigate", metrics=second_metrics, use_cache=True)

    assert calls == [sample]
    assert first_metrics.metadata["cache_hit"] is False
    assert second_metrics.metadata["cache_hit"] is True
    assert "source analysis" not in {stage.stage for stage in second_metrics.stages}


def test_digest_cache_reports_metrics_hit():
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    text = "config system global\nend\n"
    digest = compute_source_digest(text, "fortigate")
    analysis = {"reused": True}
    app.extensions["analysis_cache"].put("fortigate", digest, analysis)
    metrics = SourceReportMetrics()

    with app.test_request_context("/api/test", method="POST", json={"source_digest": digest}):
        session_id = _source_session_id()
        app.extensions["source_session_store"].register(session_id, "fortigate", digest)
        app.extensions["analysis_cache"].put("fortigate", digest, analysis)
        entry = analyze_request_source({"source_digest": digest}, "fortigate", metrics=metrics)

    assert entry.analysis is analysis
    assert metrics.metadata["cache_hit"] is True


def test_digest_cache_rejects_a_different_source_session():
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    text = "config system global\nend\n"
    digest = compute_source_digest(text, "fortigate")
    app.extensions["analysis_cache"].put("fortigate", digest, {"reused": True})

    with app.test_request_context("/api/test", method="POST", json={"source_digest": digest}):
        session["_fwmigrate_source_session"] = "owner-session"
        app.extensions["source_session_store"].register("owner-session", "fortigate", digest)
        assert analyze_request_source({"source_digest": digest}, "fortigate").analysis == {"reused": True}

    with app.test_request_context("/api/test", method="POST", json={"source_digest": digest}):
        session["_fwmigrate_source_session"] = "other-session"
        with pytest.raises(SourceCacheExpiredError, match="Cached source expired"):
            analyze_request_source({"source_digest": digest}, "fortigate")


def test_preview_digest_is_bound_to_the_request_session_cookie():
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    client = app.test_client()
    response = client.post(
        "/api/preview",
        data={
            "file": (io.BytesIO(b"config system global\n    set hostname SESSION-TEST\nend\n"), "fg.conf"),
            "source_vendor": "fortigate",
            "defer_details": "true",
        },
    )
    assert response.status_code == 200
    payload = response.get_json()
    digest = payload["source_digest"]
    assert response.headers.get("Set-Cookie")

    same_session = client.post(
        "/api/preview/section",
        json={"source_vendor": "fortigate", "source_digest": digest, "section": "addresses"},
    )
    other_session = app.test_client().post(
        "/api/preview/section",
        json={"source_vendor": "fortigate", "source_digest": digest, "section": "addresses"},
    )
    assert same_session.status_code == 200
    assert other_session.status_code == 410


def test_clone_preview_separates_mutable_analysis_state():
    analysis = {"config": {"policies": [{"name": "original"}]}}
    entry = RequestSource("fortigate", "digest", analysis)

    clone = _clone_preview(entry)
    clone["config"]["policies"][0]["name"] = "changed"  # type: ignore[index]

    assert clone is not analysis
    assert analysis["config"]["policies"][0]["name"] == "original"


def test_asa_collection_snapshot_does_not_enter_text_only_digest_cache():
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    source = "hostname asa-cache\ninterface GigabitEthernet0/0\n nameif outside\n"
    snapshot = make_snapshot(CollectedSource(
        "cisco_asa", source, "asa.cfg", "ssh", CollectionStatus.SUCCESS,
        {"multi_context": False}, (CollectionPart("running-config", "SUCCESS", True, 1),),
    ))
    with app.test_request_context("/api/test", method="POST", json={"source": snapshot}):
        entry = analyze_request_source({"source": snapshot}, "cisco_asa", use_cache=True)
    assert app.extensions["analysis_cache"].get("cisco_asa", entry.source_digest) is None
    assert app.extensions["sealed_source_store"].get_text("cisco_asa", entry.source_digest) is None
    with app.test_request_context("/api/test", method="POST", json={"source_digest": entry.source_digest}):
        with pytest.raises(ValueError, match="Cached source expired"):
            analyze_request_source({"source_digest": entry.source_digest}, "cisco_asa", use_cache=True)


def test_preview_exposes_analysis_cached_and_phase6_stage_metrics():
    cached_app = create_app({"TESTING": True, "WEB_MODE": "local"})
    cached_resp = cached_app.test_client().post(
        "/api/preview",
        data={
            "file": (io.BytesIO(b"config system global\n    set hostname CACHED-PREVIEW\nend\n"), "fg.conf"),
            "source_vendor": "fortigate",
            "defer_details": "true",
            "collect_metrics": "true",
        },
    )
    assert cached_resp.status_code == 200
    cached_payload = cached_resp.get_json()
    assert cached_payload["analysis_cached"] is True
    stage_names = {item["stage"] for item in cached_payload["diagnostics"]["metrics"]["stages"]}
    assert {"input_decoding", "source_sanitization", "cache_estimation", "web_preview_construction", "preview_total"} <= stage_names
    assert "serialization;dur=" in cached_resp.headers.get("Server-Timing", "")

    uncached_app = create_app({
        "TESTING": True,
        "WEB_MODE": "local",
        "ANALYSIS_CACHE_MAX_ESTIMATE_OBJECTS": 1,
    })
    uncached_resp = uncached_app.test_client().post(
        "/api/preview",
        data={
            "file": (io.BytesIO(b"config system global\n    set hostname UNCACHED-PREVIEW\nend\n"), "fg.conf"),
            "source_vendor": "fortigate",
            "defer_details": "true",
        },
    )
    assert uncached_resp.status_code == 200
    assert uncached_resp.get_json()["analysis_cached"] is False


def test_obsolete_speculative_request_does_not_compute_and_foreground_recovers():
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    client = app.test_client()
    preview = client.post(
        "/api/preview",
        data={
            "source_vendor": "fortigate",
            "file": (io.BytesIO(b"config firewall address\n edit host\n set subnet 10.0.0.1 255.255.255.255\n next\nend\n"), "fg.conf"),
            "defer_details": "true",
        },
    )
    assert preview.status_code == 200
    digest = preview.get_json()["source_digest"]
    payload = {"source_vendor": "fortigate", "source_digest": digest, "section": "addresses"}
    speculative = {**payload, "prefetch": True}
    assert app.test_client().post("/api/preview/section", json=speculative).status_code == 409
    assert client.post("/api/preview/section", json=speculative).status_code == 409
    assert app.test_client().post("/api/preview/section", json=payload).status_code == 410
    assert client.post("/api/preview/section", json=payload).status_code == 200
    cache = app.extensions["analysis_cache"]
    cache.evict("fortigate", digest)
    assert app.extensions["sealed_source_store"].get_text("fortigate", digest) is not None
    before = cache.stats()["loads"]
    assert client.post("/api/preview/section", json=speculative).status_code == 409
    assert cache.stats()["loads"] == before
    assert not cache.has_valid("fortigate", digest)
    normal = client.post("/api/preview/section", json=payload)
    assert normal.status_code == 200
    assert normal.get_json()["rows"][0]["name"] == "host"
    assert cache.has_valid("fortigate", digest)


def test_preview_evidence_id_is_bound_to_the_registered_source():
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    client = app.test_client()
    text = b"config firewall address\n edit host\n set subnet 10.0.0.1 255.255.255.255\n next\nend\n"

    def upload(name):
        response = client.post("/api/preview", data={
            "source_vendor": "fortigate",
            "file": (io.BytesIO(text), name),
            "defer_details": "true",
        })
        assert response.status_code == 200
        return response.get_json()

    first = upload("first.conf")
    second = upload("second.conf")
    assert first["source_digest"] == second["source_digest"]
    assert first["evidence_id"] != second["evidence_id"]
    for preview in (first, second):
        payload = {"source_vendor": "fortigate", "source_digest": preview["source_digest"],
                   "evidence_id": preview["evidence_id"], "section": "addresses"}
        assert client.post("/api/preview/section", json=payload).status_code == 200
    payload["evidence_id"] = "unknown"
    assert client.post("/api/preview/section", json=payload).status_code == 410
    payload["evidence_id"] = []
    assert client.post("/api/preview/section", json=payload).status_code == 400
    assert app.extensions["analysis_cache"].stats()["entries"] == 1


def test_reset_during_analysis_does_not_remove_another_sessions_shared_core():
    import threading
    from concurrent.futures import ThreadPoolExecutor
    from fwmigrate.application.source.session import SourceSessionCoordinator
    from fwmigrate.infrastructure.cache import SourceSessionStore

    cache = AnalysisCache()
    sealed = SealedSourceStore()
    sessions = SourceSessionStore()
    coordinator = SourceSessionCoordinator(
        analysis_cache=cache, sealed_source_store=sealed, source_session_store=sessions,
    )
    vendor, digest = "fortigate", "shared"
    coordinator.store_source_bytes(vendor, digest, b"source", session_id="first")
    coordinator.store_source_bytes(vendor, digest, b"source", session_id="second")
    started = threading.Event()
    release = threading.Event()
    result = {"analysis": True}

    def load():
        started.set()
        assert release.wait(timeout=5)
        return result

    with ThreadPoolExecutor(max_workers=1) as pool:
        pending = pool.submit(coordinator.get_or_load_analysis, vendor, digest, load, session_id="first")
        try:
            assert started.wait(timeout=5)
            coordinator.reset_session("first")
            assert not coordinator.authorize("first", vendor, digest)
            assert coordinator.authorize("second", vendor, digest)
        finally:
            release.set()
        assert pending.result(timeout=5)[0] is result
    assert cache.get(vendor, digest) is result
    assert sealed.get_text(vendor, digest) == "source"
    coordinator.reset_session("second")
    assert not cache.has_valid(vendor, digest)
    assert sealed.get_text(vendor, digest) is None


def test_migration_review_cache_is_session_and_evidence_bound():
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    cache = AnalysisCache(max_bytes=1_000_000)
    app.extensions["analysis_cache"] = cache
    source = RequestSource("fortigate", "source", {"source": True}, cache_key=("fortigate", "source"))
    target = RequestSource("palo_alto", "target", {"target": True}, cache_key=("palo_alto", "target"))
    cache.put(*source.cache_key, source.analysis)
    cache.put(*target.cache_key, target.analysis)
    calls = []

    def build(analysis, options, digest, **destination):
        calls.append((options, destination))
        return {"draft": {"value": len(calls)}, "plan": ("item",)}

    with app.test_request_context("/api/test"):
        session_id = _source_session_id()
        first = cached_migration_review(source, {"zone": "LAN"}, build)
        first.pop("plan")  # API projection must not mutate the retained review.
        assert cached_migration_review(source, {"zone": "LAN"}, build)["plan"] == ("item",)
        assert len(calls) == 1
        cached_migration_review(source, {"zone": "DMZ"}, build)
        cached_migration_review(source, {"zone": "LAN"}, build, target_entry=target,
                                target=target.analysis, target_metadata={"context": "vsys1"})
        cached_migration_review(source, {"zone": "LAN"}, build, target_entry=target,
                                target=target.analysis, target_metadata={"context": "vsys1"})
        assert len(calls) == 3
        cached_migration_review(source, {"zone": "LAN"}, build, target_entry=target,
                                target=target.analysis, target_metadata={"context": "vsys2"})
        assert len(calls) == 4
    with app.test_request_context("/api/test"):
        assert _source_session_id() != session_id
        cached_migration_review(source, {"zone": "LAN"}, build)
        assert len(calls) == 5
