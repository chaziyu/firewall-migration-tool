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

def test_interface_pat_needs_proven_destination_and_preserves_order():
    from fwmigrate.vendors.palo_alto.source_model import PANScope
    from fwmigrate.vendors.palo_alto.model.nat import PANNATRule, PANDynamicIPAndPortTranslation
    from fwmigrate.conversion.palo_alto_to_cisco_asa.planning.nat import plan_nat
    from fwmigrate.conversion.palo_alto_to_cisco_asa.planning.egress_zone import RouteZone
    scope = PANScope(kind="vsys",name="vsys1",device_name="fw")
    def interface(key, nameif, address):
        return SimpleNamespace(key=key, blockers=(), settings=(("nameif",nameif),("address",address)))
    interfaces = {"ethernet1/1":interface("i1","inside","10.0.0.1/24"),"ethernet1/2":interface("i2","outside","192.0.2.10/24")}
    memberships = {"ethernet1/1":["trust"],"ethernet1/2":["untrust"]}
    def address(name, prefix):
        return SimpleNamespace(key=name,target_name=name,source_name=name,family="address",blockers=(),
            settings=(("address_type","prefix"),("value",prefix)))
    objects = [address("lan","10.0.0.0/24"), address("remote","203.0.113.0/24")]
    rule = PANNATRule(name="pat",source_path="nat/pat",scope=scope,source_order=1,rulebase_position="local",
        disabled="no",from_zones=["trust"],to_zones=["untrust"],source=["lan"],destination=["remote"],service="any",
        source_translation=PANDynamicIPAndPortTranslation(translation_type="dynamic-ip-and-port",interface="ethernet1/2",ip="192.0.2.10"))
    second = rule.model_copy(update={"name":"second","source_path":"nat/second","source_order":2})
    source = SimpleNamespace(nat_rules=[second,rule])
    options = SimpleNamespace(new_target_confirmed=True)
    rows, blocked = plan_nat(source, scope, options, objects, interfaces, memberships, (RouteZone("203.0.113.0/24","untrust"),), True)
    assert not blocked
    assert rows[0].key in rows[1].dependencies
    assert dict(rows[0].settings)["commands"] == ("nat (inside,outside) source dynamic lan interface destination static remote remote",)
    rows, blocked = plan_nat(source, scope, options, objects, interfaces, memberships, (RouteZone("203.0.113.0/24","trust"),), True)
    assert blocked and all(row.blockers for row in rows)
