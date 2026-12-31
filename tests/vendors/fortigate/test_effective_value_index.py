from __future__ import annotations

from fwmigrate.vendors.fortigate.transform.effective_values import EffectiveValueIndex, FGEffectiveValue
from fwmigrate.vendors.fortigate.model.common.scope import source_scope
from fwmigrate.vendors.fortigate.model.common.source_identity import FGSourceIdentity
from fwmigrate.vendors.fortigate.relationships.references.models import ResolutionStatus


def _value(name: str, value: str) -> FGEffectiveValue:
    identity = FGSourceIdentity(source_scope("vdom", "root"), "firewall policy", name)
    return FGEffectiveValue("root", "policy", name, "action", value, "7.4.6", "ref", source_identity=identity)


def test_index_preserves_scoped_lookups_and_marks_duplicates_ambiguous() -> None:
    first = _value("1", "deny")
    second = _value("2", "accept")
    index = EffectiveValueIndex.build((_value("1", "deny"), _value("2", "accept")))
    assert index.resolve_identity(first.source_identity, "action") == (ResolutionStatus.RESOLVED, "deny")
    assert index.resolve_identity(second.source_identity, "action") == (ResolutionStatus.RESOLVED, "accept")

    duplicate = EffectiveValueIndex.build((_value("1", "deny"), _value("1", "accept")))
    assert duplicate.resolve_identity(first.source_identity, "action") == (ResolutionStatus.AMBIGUOUS, None)


def test_identity_index_uses_supplied_source_identity_and_preserves_collisions():
    identity = FGSourceIdentity(source_scope("vdom", "root"), "firewall policy", "1")
    first = FGEffectiveValue("root", "policy", "1", "action", "deny", "7.4.6", "ref",
                             source_identity=identity)
    second = FGEffectiveValue("root", "policy", "1", "action", "accept", "7.4.6", "ref",
                              source_identity=identity)
    assert EffectiveValueIndex.build((first,)).resolve_identity(identity, "action") == (
        ResolutionStatus.RESOLVED, "deny",
    )
    assert EffectiveValueIndex.build((first, second)).resolve_identity(identity, "action") == (
        ResolutionStatus.AMBIGUOUS, None,
    )
