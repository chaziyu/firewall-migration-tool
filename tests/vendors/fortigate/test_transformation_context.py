from __future__ import annotations

from copy import deepcopy

from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter
from fwmigrate.vendors.fortigate.transform.contracts import EvidenceOrigin, FieldEvidence, SemanticStatus


def _analyze(source: str):
    return FortiGateSourceReporter().analyze_source(source)


def test_transformation_context_is_analysis_scoped_and_does_not_mutate_source() -> None:
    source = '''config firewall address
    edit "web"
        set subnet 192.0.2.1 255.255.255.255
    next
end
'''
    first = _analyze(source)
    second = _analyze(source)
    first_config_before = first.extracted.config.model_dump(mode="python")
    second_config_before = second.extracted.config.model_dump(mode="python")

    first_context = first.derived.transformation_context
    second_context = second.derived.transformation_context
    assert first_context is not None and second_context is not None
    assert first_context is not second_context
    assert first_context.references is first.derived.references
    assert second_context.references is second.derived.references
    assert first_context._memo is not second_context._memo
    assert first.extracted.config.model_dump(mode="python") == first_config_before
    assert second.extracted.config.model_dump(mode="python") == second_config_before
    cloned = deepcopy(first.derived)
    assert cloned.transformation_context is not first_context
    assert cloned.transformation_context._memo == {}


def test_transformation_context_memo_is_bounded_and_reuses_live_entries() -> None:
    analysis = _analyze("config firewall policy\n    edit 1\n    next\nend\n")
    context = analysis.derived.transformation_context
    assert context is not None
    context.max_memo_entries = 2
    assert context.memoized("test", "a", lambda: object()) is context.memoized("test", "a", lambda: object())
    context.memoized("test", "b", lambda: "b")
    context.memoized("test", "c", lambda: "c")
    assert len(context._memo) == 2
    assert ("test", "a") not in context._memo


def test_field_evidence_uses_existing_source_identity_contract() -> None:
    analysis = _analyze("config firewall address\n    edit \"web\"\n    next\nend\n")
    identity = analysis.derived.references.iter_candidates().__next__()[1].identity
    evidence = FieldEvidence(
        source_identity=identity,
        field="subnet",
        origin=EvidenceOrigin.UNKNOWN,
        status=SemanticStatus.UNRESOLVED,
    )
    assert evidence.source_identity is identity
    assert evidence.origin is EvidenceOrigin.UNKNOWN
    assert evidence.status is SemanticStatus.UNRESOLVED
