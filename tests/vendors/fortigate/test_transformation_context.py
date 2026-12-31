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
    assert first_context.vpn_group_ranges is not second_context.vpn_group_ranges
    assert first.extracted.config.model_dump(mode="python") == first_config_before
    assert second.extracted.config.model_dump(mode="python") == second_config_before
    cloned = deepcopy(first.derived)
    assert cloned.transformation_context is not first_context
    assert cloned.transformation_context.vpn_group_ranges == {}


def test_vpn_group_cache_is_bounded_and_scoped():
    from fwmigrate.vendors.fortigate.model.objects.address import FGAddressGroup
    from fwmigrate.vendors.fortigate.transform.vpn.selectors import _group_to_ranges

    analysis = _analyze("")
    context = analysis.derived.transformation_context
    groups = [FGAddressGroup(name=f"group-{i}") for i in range(65)]
    for group in groups:
        _group_to_ranges(group, references=context.references, vdom="root", ipv6=False, context=context)
    assert len(context.vpn_group_ranges) == 64
    assert (id(groups[0]), "root", False) not in context.vpn_group_ranges
    assert (id(groups[-1]), "root", False) in context.vpn_group_ranges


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
