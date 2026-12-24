from types import SimpleNamespace
from fwmigrate.conversion.palo_alto_to_juniper_srx.models import SRXPlanItem
from fwmigrate.conversion.palo_alto_to_juniper_srx.planning.nat import _prefixes
from fwmigrate.conversion.palo_alto_to_juniper_srx.rendering.renderer import _commands

def test_source_nat_renderer_preserves_zone_pair_and_exemption():
    item = SRXPlanItem("n", "source_nat", "vsys1", "nat", "exempt", "nat", "rule1",
        (("rule_set", "rs1"), ("from_zone", "trust"), ("to_zone", "untrust"),
         ("source_prefixes", ("10.0.0.0/24",)), ("destination_prefixes", ("0.0.0.0/0",)),
         ("action", "off")))
    commands = _commands(item, {})
    assert "set security nat source rule-set rs1 from zone trust" in commands
    assert commands[-1] == "set security nat source rule-set rs1 rule rule1 then source-nat off"

def test_nat_prefixes_reject_ambiguous_or_unresolved_references():
    import pytest
    row = SimpleNamespace(source_name="net", family="address", blockers=(), key="a",
                          settings=(("address_type", "prefix"), ("value", "10.0.0.0/24")))
    assert _prefixes(["net"], [row]) == (("10.0.0.0/24",), ("a",))
    assert _prefixes(["any"], []) == (("0.0.0.0/0",), ())
    with pytest.raises(ValueError):
        _prefixes(["net"], [row, row])
    with pytest.raises(ValueError):
        _prefixes(["any", "net"], [row])


def test_routed_host_pool_requires_confirmation_and_excludes_connected_networks():
    import pytest
    from types import SimpleNamespace
    from fwmigrate.conversion.palo_alto_to_juniper_srx.planning.nat import _routed_pool
    tr = SimpleNamespace(translated_addresses=["public"], interface=None, ip=None)
    obj = SimpleNamespace(source_name="public", family="address", key="a", blockers=(),
                          settings=(("address_type", "prefix"), ("value", "203.0.113.5/32")))
    link = SimpleNamespace(key="i", blockers=(), settings=(("address", "192.0.2.1/24"),))
    assert _routed_pool(tr, [obj], {"wan": [link]}, "confirmed") == ("203.0.113.5/32", ("a", "i"))
    with pytest.raises(ValueError, match="CONFIRMATION_REQUIRED"):
        _routed_pool(tr, [obj], {"wan": [link]}, None)
    link.settings = (("address", "203.0.113.1/24"),)
    with pytest.raises(ValueError, match="PROXY_ARP"):
        _routed_pool(tr, [obj], {"wan": [link]}, "confirmed")


def test_source_nat_pool_renderer_creates_pool_before_rule():
    from fwmigrate.conversion.palo_alto_to_juniper_srx.models import SRXPlanItem
    from fwmigrate.conversion.palo_alto_to_juniper_srx.rendering.renderer import _commands
    row = SRXPlanItem("n", "source_nat", "vsys1", "nat", "pat", "nat", "rule1",
        (("rule_set", "rs1"), ("from_zone", "trust"), ("to_zone", "untrust"),
         ("source_prefixes", ("10.0.0.0/24",)), ("destination_prefixes", ("0.0.0.0/0",)),
         ("action", "pool"), ("pool_name", "pool1"), ("pool_address", "203.0.113.5/32")))
    commands = _commands(row, {})
    assert commands[0] == "set security nat source pool pool1 address 203.0.113.5/32"
    assert commands[-1] == "set security nat source rule-set rs1 rule rule1 then source-nat pool pool1"
