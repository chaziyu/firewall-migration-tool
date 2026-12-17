from types import SimpleNamespace as N
import pytest

from fwmigrate.conversion.checkpoint_ordered_layers import flatten_ordered_layers, LayerProofError


def scenario():
    layers = (N(uid="l1", name="Network"), N(uid="l2", name="Restrictions"))
    def row(uid, layer, order, src, dst, service, action):
        return N(uid=uid, layer_uid=layer, layer=None, rule_number=order, enabled=True,
                 source=src, destination=dst, service=service, action=action, track="None")
    rules = [row("a","l1",1,["client"],["Any"],["Any"],"Accept"),
             row("b","l1",2,["Any"],["Any"],["Any"],"Accept"),
             row("c","l2",1,["Any"],["server"],["https"],"Drop"),
             row("d","l2",2,["Any"],["Any"],["Any"],"Accept")]
    def index(*names):
        return N(by_uid={}, by_name={name:N(key=name,source_name=name,blockers=()) for name in names}, ambiguous_names=set())
    return N(access_layers=layers, access_rules=rules, nat_rules=(), traffic_blockers=()), index("client","server"), index("https")


def test_flatten_retains_first_match_and_cleanup():
    scoped, objects, services = scenario()
    flat = flatten_ordered_layers(scoped, objects, services)
    def match(rule, packet):
        return all(refs == ["Any"] or value in refs
                   for refs,value in zip((rule.source,rule.destination,rule.service),packet))
    def decide(rows, packet):
        return next((row.action for row in rows if match(row,packet)), "Drop")
    from itertools import product
    for packet in product(("client","other"),("server","other"),("https","other")):
        first = decide(scoped.access_rules[:2],packet)
        expected = decide(scoped.access_rules[2:],packet) if first == "Accept" else "Drop"
        assert decide(flat,packet) == expected
    assert flat[-1].action == "Drop"
    assert len({row.uid for row in flat}) == len(flat)
    # Fallthrough in second layer must not proceed to later first-layer rule.
    scoped.access_rules.pop()
    flat = flatten_ordered_layers(scoped, objects, services)
    assert decide(flat,("client","other","other")) == "Drop"


def test_unsupported_intersection_logging_and_nat():
    scoped, objects, services = scenario()
    scoped.access_rules[2].source = ["server"]
    with pytest.raises(LayerProofError, match="INTERSECTION"):
        flatten_ordered_layers(scoped, objects, services)
    scoped.access_rules[2].source = ["Any"]
    scoped.access_rules[0].track = "Log"
    with pytest.raises(LayerProofError, match="SEMANTICS"):
        flatten_ordered_layers(scoped, objects, services)
    scoped.access_rules[0].track = "None"
    scoped.nat_rules = (N(enabled=True),)
    with pytest.raises(LayerProofError, match="NAT"):
        flatten_ordered_layers(scoped, objects, services)


@pytest.mark.parametrize("pair", ["checkpoint_to_fortigate", "checkpoint_to_palo_alto"])
def test_atomic_layer_approval(pair):
    from importlib import import_module
    dep = import_module(f"fwmigrate.conversion.{pair}.plan_dependencies")
    plan = N(items=(N(key="a",source_kind="CPOrderedLayerBranch"),N(key="b",source_kind="CPOrderedLayerBranch")))
    with pytest.raises(ValueError, match="atomic"):
        dep.require_atomic_layer_selection(plan, {"a"})
    dep.require_atomic_layer_selection(plan, {"a","b"})
