from types import SimpleNamespace
import pytest
from fwmigrate.conversion.palo_alto_to_cisco_asa.planning.nat import _no_translation, _prefix_object
from fwmigrate.conversion.palo_alto_to_cisco_asa.plan_dependencies import TRAFFIC

def test_nat_translation_absence_is_not_unresolved_translation():
    rule = SimpleNamespace(source_translation=None, destination_translation=None,
                           dynamic_destination_translation=None, explicit_fields=set())
    assert _no_translation(rule)
    rule.explicit_fields = {"source_translation"}
    assert not _no_translation(rule)

def test_nat_requires_exact_named_prefix_and_atomic_approval():
    row = SimpleNamespace(source_name="net", family="address", blockers=(),
                          settings=(("address_type", "prefix"), ("value", "10.0.0.0/24")))
    assert _prefix_object(["net"], [row]) == row
    with pytest.raises(ValueError):
        _prefix_object(["net"], [row, row])
    with pytest.raises(ValueError):
        _prefix_object(["any"], [row])
    assert "nat" in TRAFFIC
