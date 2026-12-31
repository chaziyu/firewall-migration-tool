"""Run-scoped extraction lifecycle and deterministic execution contracts."""

from types import SimpleNamespace

import pytest

from fwmigrate.source_reporting.metrics import SourceReportMetrics
from fwmigrate.vendors.fortigate.extraction import extractor
from fwmigrate.vendors.fortigate.extraction.evaluation import evaluate_nodes
from fwmigrate.vendors.fortigate.parser import parse_fortigate_config


class ReleasableTree:
    def __init__(self):
        self.tree = parse_fortigate_config("config firewall address\n edit a\n next\nend\n")
        self.releases = 0

    def __getattr__(self, name):
        return getattr(self.tree, name)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.release()

    def release(self):
        self.releases += 1
        release = getattr(self.tree, "release", None)
        if callable(release):
            release()


def test_one_index_ordered_bindings_and_evidence_before_release(monkeypatch):
    tree = ReleasableTree()
    events = []
    edit = tree.tree.configs[0].edits[0]
    original_build = extractor.SectionIndex.build
    original_inventory = extractor.capture_source_objects
    original_metadata = extractor.capture_source_metadata
    evaluations = []

    def build(cls, source):
        events.append("index")
        return original_build(source)

    def execute(name):
        def run(index, config):
            events.append(name)
            evaluations.append(evaluate_nodes("firewall address", (edit,)))
        return SimpleNamespace(execute=run)

    def inventory(index):
        events.append("inventory")
        assert tree.releases == 0
        return original_inventory(index)

    def metadata(source, *, index):
        events.append("metadata")
        assert tree.releases == 0
        return original_metadata(source, index=index)

    monkeypatch.setattr(extractor.SectionIndex, "build", classmethod(build))
    monkeypatch.setattr(extractor, "SECTIONS", tuple(
        SimpleNamespace(handler=execute(name).execute, destination=("objects", ""), invocations=((),))
        for name in ("first", "second")
    ))
    monkeypatch.setattr(extractor, "capture_source_objects", inventory)
    monkeypatch.setattr(extractor, "capture_source_metadata", metadata)
    metrics = SourceReportMetrics()
    with tree:
        result = extractor.extract_fortigate_config(tree, metrics=metrics)
        assert tree.releases == 0
    assert events == ["index", "first", "second", "inventory", "metadata"]
    assert evaluations[0] is evaluations[1]
    with pytest.raises(RuntimeError, match="released"):
        evaluate_nodes("firewall address", (edit,))
    with parse_fortigate_config("config firewall address\nedit a\nnext\nend\n") as fresh:
        assert evaluate_nodes("firewall address", (fresh.configs[0].edits[0],)) is not evaluations[0]
    assert tree.releases == 1
    assert len(result.source_objects) == 1
    assert metrics.metadata["source_object_count"] == 1
    assert [stage.stage for stage in metrics.stages] == [
        "fortigate_section_index", "fortigate_typed_extraction", "fortigate_source_evidence",
    ]


@pytest.mark.parametrize("stage", ["config", "index", "binding", "inventory", "metadata"])
def test_release_and_cache_cleanup_on_failure(monkeypatch, stage):
    tree = ReleasableTree()
    edit = tree.tree.configs[0].edits[0]
    evaluated = []

    def fail(*args, **kwargs):
        raise RuntimeError("synthetic failure")

    def execute(*args):
        evaluated.append(evaluate_nodes("firewall address", (edit,)))
        if stage == "binding":
            fail()

    monkeypatch.setattr(extractor, "SECTIONS", (
        SimpleNamespace(handler=execute, destination=("objects", ""), invocations=((),)),
    ))
    if stage == "config":
        monkeypatch.setattr(extractor, "FortiGateConfig", fail)
    elif stage == "index":
        monkeypatch.setattr(extractor.SectionIndex, "build", fail)
    elif stage == "inventory":
        monkeypatch.setattr(extractor, "capture_source_objects", fail)
    elif stage == "metadata":
        monkeypatch.setattr(extractor, "capture_source_metadata", fail)
    with pytest.raises(RuntimeError, match="synthetic failure"), tree:
        extractor.extract_fortigate_config(tree)
    assert tree.releases == 1
    if evaluated:
        with pytest.raises(RuntimeError, match="released"):
            evaluate_nodes("firewall address", (edit,))
        with parse_fortigate_config("config firewall address\nedit a\nnext\nend\n") as fresh:
            assert evaluate_nodes("firewall address", (fresh.configs[0].edits[0],)) is not evaluated[0]
