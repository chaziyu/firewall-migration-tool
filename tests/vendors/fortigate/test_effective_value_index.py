from __future__ import annotations

from fwmigrate.vendors.fortigate.transform.effective_values import EffectiveValueIndex, FGEffectiveValue


def _value(name: str, value: str) -> FGEffectiveValue:
    return FGEffectiveValue("root", "policy", name, "action", value, "7.4.6", "ref")


def test_index_preserves_unique_legacy_lookups_and_marks_duplicates_ambiguous() -> None:
    index = EffectiveValueIndex.build((_value("1", "deny"), _value("2", "accept")))
    assert index.lookup("root", "policy", "1", "action") == "deny"
    assert index.lookup("root", "policy", "2", "action") == "accept"

    duplicate = EffectiveValueIndex.build((_value("1", "deny"), _value("1", "accept")))
    assert duplicate.lookup("root", "policy", "1", "action") is None
    assert duplicate.ambiguous_legacy_keys == frozenset({("root", "policy", "1", "action")})
