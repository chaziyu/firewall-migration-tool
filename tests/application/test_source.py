import pytest

from fwmigrate.application.source import (
    SourceApplicationService,
    compute_source_digest,
    require_complete_collection,
)
from fwmigrate.collection import CollectionStatus
from fwmigrate.collection.snapshot import CollectedSource, CollectionPart, make_snapshot
from fwmigrate.source_reporting import source_reporters
from fwmigrate.web_support.analysis_cache import AnalysisCache, SealedSourceStore


class _Metrics:
    def __init__(self):
        self.metadata = {}
        self.stages = []

    def set_metadata(self, key, value):
        self.metadata[key] = value

    def add(self, stage, duration_ms):
        self.stages.append((stage, duration_ms))


def test_source_service_analyzes_and_reuses_digest_without_flask(monkeypatch):
    calls = []

    class Reporter:
        def analyze_source(self, text, **kwargs):
            calls.append(text)
            return {"text": text}

    monkeypatch.setattr(source_reporters, "get", lambda _vendor: Reporter())
    cache = AnalysisCache()
    sealed = SealedSourceStore()
    service = SourceApplicationService(cache, sealed)
    metrics = _Metrics()

    first = service.analyze_text("fortigate", "config system global", use_cache=True, metrics=metrics)
    second = service.analyze_digest("fortigate", first.source_digest, metrics=metrics)

    assert first.analysis is second.analysis
    assert second.evidence is None
    assert calls == ["config system global"]
    assert metrics.metadata["cache_hit"] is True


def test_source_service_keeps_cisco_asa_collection_analysis_uncached(monkeypatch):
    calls = []

    class Reporter:
        def analyze_source(self, text, **kwargs):
            calls.append(text)
            return object()

    monkeypatch.setattr(source_reporters, "get", lambda _vendor: Reporter())
    cache = AnalysisCache()
    sealed = SealedSourceStore()
    service = SourceApplicationService(cache, sealed)

    first = service.analyze_text("cisco_asa", "show version", collection_snapshot=True, use_cache=True)
    second = service.analyze_text("cisco_asa", "show version", collection_snapshot=True, use_cache=True)

    assert first.source_digest == compute_source_digest("show version", "cisco_asa", collection_snapshot=True)
    assert first.analysis is not second.analysis
    assert calls == ["show version", "show version"]
    assert len(cache) == 0
    assert len(sealed) == 0


def test_source_service_resolves_collection_snapshot_without_flask(monkeypatch):
    class Reporter:
        def analyze_source(self, text, **kwargs):
            return {"text": text}

    monkeypatch.setattr(source_reporters, "get", lambda _vendor: Reporter())
    service = SourceApplicationService()
    snapshot = make_snapshot(CollectedSource(
        "cisco_asa",
        "hostname asa-service\n",
        "asa.cfg",
        "ssh",
        CollectionStatus.SUCCESS,
        {"multi_context": False},
        (CollectionPart("running-config", "SUCCESS", True, 1),),
    ))

    entry = service.analyze_evidence("cisco_asa", snapshot)

    assert entry.collection_status is CollectionStatus.SUCCESS
    assert entry.evidence["format"] == snapshot["format"]
    assert entry.analysis == {"text": "hostname asa-service\n"}


def test_source_service_validates_source_references_and_evidence_limits():
    service = SourceApplicationService()

    with pytest.raises(ValueError, match="Invalid source digest"):
        service.analyze_reference("fortigate", "not-a-digest")

    with pytest.raises(ValueError, match="Source configuration exceeds the size limit"):
        service.analyze_evidence(
            "fortigate",
            {"vendor": "fortigate", "source_text": "x" * 9},
            max_bytes=8,
        )


def test_source_service_preserves_incomplete_collection_metadata_on_digest_lookup(monkeypatch):
    class Reporter:
        def analyze_source(self, text, **kwargs):
            return {"text": text}

    monkeypatch.setattr(source_reporters, "get", lambda _vendor: Reporter())
    service = SourceApplicationService(AnalysisCache(), SealedSourceStore())
    snapshot = make_snapshot(CollectedSource(
        "fortigate",
        "config system global\nend\n",
        "partial.conf",
        "api",
        CollectionStatus.PARTIAL,
        {},
        (CollectionPart("system-global", "PARTIAL", False, 1),),
    ))

    first = service.analyze_evidence("fortigate", snapshot, use_cache=True)
    cached = service.analyze_digest("fortigate", first.source_digest)

    assert cached.collection_status is CollectionStatus.PARTIAL
    assert cached.evidence["parts"][0]["complete"] is False
    with pytest.raises(ValueError, match="complete live collection"):
        require_complete_collection(cached)
