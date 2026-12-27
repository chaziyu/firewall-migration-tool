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
    hosts = [N(uid="client",name="client",ipv4_address="10.0.0.1"), N(uid="server",name="server",ipv4_address="10.0.0.2")]
    return N(access_layers=layers, access_rules=rules, nat_rules=(), traffic_blockers=(), hosts=hosts), index("client","server"), index("https")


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
    # Distinct static hosts are disjoint and therefore safely skipped.
    assert flatten_ordered_layers(scoped, objects, services)
    scoped.access_rules[0].service = ["https"]
    scoped.access_rules[2].source = ["Any"]
    scoped.access_rules[2].service = ["ssh"]
    services.by_name["ssh"] = N(key="ssh", source_name="ssh", blockers=())
    with pytest.raises(LayerProofError, match="INTERSECTION"):
        flatten_ordered_layers(scoped, objects, services)
    scoped.access_rules[0].service = ["Any"]
    scoped.access_rules[2].service = ["https"]
    scoped.access_rules[0].track = "Log"
    with pytest.raises(LayerProofError, match="SEMANTICS"):
        flatten_ordered_layers(scoped, objects, services)
    scoped.access_rules[0].track = "None"
    scoped.nat_rules = (N(enabled=True),)
    with pytest.raises(LayerProofError, match="NAT"):
        flatten_ordered_layers(scoped, objects, services)


@pytest.mark.parametrize("pair", ["checkpoint_to_fortigate", "checkpoint_to_palo_alto"])
def test_atomic_layer_dispositions_block_entire_table(pair):
    from importlib import import_module
    dep = import_module(f"fwmigrate.conversion.{pair}.plan_dependencies")
    def item(key, kind, blockers=(), dependencies=()):
        return N(key=key, source_kind=kind, family="policy", section="policy", source_order=0,
                 target_name=key, target_vdom="root", target_vsys="vsys1", blockers=blockers,
                 dependencies=dependencies, target_disposition=None)
    a = item("a", "CPOrderedLayerBranch")
    b = item("b", "CPOrderedLayerBranch")
    cleanup = item("cleanup", "CPAccessLayerCleanup")
    child = item("child", "other", dependencies=("a",))
    plan = N(items=(a, b, cleanup, child))
    assert set(dep.dispositions(plan).values()) == {"CREATE"}
    b.blockers = ("Unsupported match",)
    assert set(dep.dispositions(plan).values()) == {"BLOCK"}


def test_static_containment_and_cleanup_any_collision():
    scoped, objects, services = scenario()
    scoped.networks = [N(uid="net",name="net",subnet4="10.0.0.0",mask_length4=24)]
    objects.by_name["net"] = N(key="net",source_name="net",blockers=())
    scoped.access_rules[2].source = ["net"]
    assert any(row.source == ["client"] and row.action == "Drop" for row in flatten_ordered_layers(scoped, objects, services))
    objects.by_name["any"] = N(key="custom",source_name="Any",blockers=())
    with pytest.raises(LayerProofError, match="CLEANUP_ANY"):
        flatten_ordered_layers(scoped, objects, services)


def test_inline_parent_cleanup_does_not_fall_through():
    scoped, objects, services = scenario()
    root, child = scoped.access_layers
    parent, later, child_drop, child_accept = scoped.access_rules
    scoped.access_layers = (root,)
    scoped.inline_links = ((parent.uid, child.uid),)
    parent.action = "Inline Layer"
    parent.inline_layer = child.uid
    child_drop.destination = ["Any"]
    child_drop.service = ["https"]
    scoped.access_rules = [parent, later, child_drop]
    flat = flatten_ordered_layers(scoped, objects, services)
    def decision(src, svc):
        return next(row.action for row in flat if
                    (row.source == ["Any"] or src in row.source)
                    and (row.service == ["Any"] or svc in row.service))
    assert decision("client", "https") == "Drop"
    assert decision("client", "other") == "Drop"
    assert decision("other", "https") == "Accept"
    scoped.access_rules.append(child_accept)
    flat = flatten_ordered_layers(scoped, objects, services)
    assert decision("client", "other") == "Accept"
    assert decision("client", "https") == "Drop"


def test_explicit_service_domains_can_prove_containment_and_disjointness():
    scoped, objects, services = scenario()
    scoped.services = [
        N(uid="https", name="https", object_type="service-tcp", port="443"),
        N(uid="web", name="web", object_type="service-tcp", port="80,443"),
        N(uid="dns", name="dns", object_type="service-udp", port="53"),
        N(uid="partial", name="partial", object_type="service-tcp", port="443,8443"),
    ]
    for row in scoped.services:
        services.by_name[row.name] = N(key=row.uid,source_name=row.name,blockers=())
    scoped.access_rules[0].service = ["web"]
    scoped.access_rules[2].service = ["https"]
    flat = flatten_ordered_layers(scoped, objects, services)
    assert any(row.source == ["client"] and row.service == ["https"] and row.action == "Drop" for row in flat)
    scoped.access_rules[2].service = ["dns"]
    flat = flatten_ordered_layers(scoped, objects, services)
    assert not any(row.source == ["client"] and row.service == ["dns"] for row in flat)
    scoped.access_rules[2].service = ["partial"]
    with pytest.raises(LayerProofError, match="INTERSECTION"):
        flatten_ordered_layers(scoped, objects, services)
