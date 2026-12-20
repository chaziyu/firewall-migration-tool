from types import SimpleNamespace as N
from ipaddress import IPv4Address

import pytest

from fwmigrate.conversion.checkpoint_address_sets import (
    StaticAddressSets, StaticAddressError, subtract_intervals,
)


def test_exact_subtraction_exhaustive_small_domains():
    for a in range(8):
        for b in range(a, 8):
            for c in range(8):
                for d in range(c, 8):
                    result = subtract_intervals(((a,b),), ((c,d),))
                    assert {x for lo,hi in result for x in range(lo,hi+1)} == set(range(a,b+1)) - set(range(c,d+1))


def fixture():
    network = N(uid="n", name="network", subnet4="10.0.0.0", mask_length4=24)
    host = N(uid="h", name="host", ipv4_address="10.0.0.5")
    group = N(uid="g", name="group", members=["n"])
    exclusion = N(uid="e", name="exclusion", include="g", except_="h")
    return N(networks=[network], hosts=[host], groups=[group], groups_with_exclusion=[exclusion]), exclusion


def test_full_ipv4_boundaries_and_union_subtraction():
    assert subtract_intervals(((0, 0xffffffff),), ((0, 0), (0xffffffff, 0xffffffff))) == ((1, 0xfffffffe),)
    assert subtract_intervals(((1, 5), (10, 20)), ((3, 12),)) == ((1, 2), (13, 20))
    assert subtract_intervals(((1, 5),), ((8, 9),)) == ((1, 5),)
    scoped, exclusion = fixture()
    proof = StaticAddressSets(scoped)
    proof.work = 0
    with pytest.raises(StaticAddressError, match="WORK_LIMIT"):
        proof.resolve(exclusion)
    scoped.hosts[0].subnet4 = "10.0.0.0"
    with pytest.raises(StaticAddressError, match="CONFLICTING_ADDRESS"):
        StaticAddressSets(scoped).resolve(exclusion)


def test_nested_groups_and_exact_boundary_ranges():
    scoped, exclusion = fixture()
    result = StaticAddressSets(scoped).resolve(exclusion)
    assert [(str(IPv4Address(a)), str(IPv4Address(b))) for a,b in result] == [
        ("10.0.0.0","10.0.0.4"), ("10.0.0.6","10.0.0.255")]
    nested = N(uid="e2", name="nested", include="e", except_="h")
    scoped.groups_with_exclusion.append(nested)
    assert StaticAddressSets(scoped).resolve(nested) == result


def test_unknown_dynamic_empty_cycle_and_conflicting_references():
    scoped, exclusion = fixture()
    for ref in ("missing", {"uid":"wrong","name":"host"}, {"uid":"h","name":"wrong"}):
        exclusion.except_ = ref
        with pytest.raises(StaticAddressError, match="REFERENCE"):
            StaticAddressSets(scoped).resolve(exclusion)
    exclusion.except_ = "n"
    with pytest.raises(StaticAddressError, match="EMPTY"):
        StaticAddressSets(scoped).resolve(exclusion)
    exclusion.except_ = "e"
    with pytest.raises(StaticAddressError, match="CYCLE"):
        StaticAddressSets(scoped).resolve(exclusion)
    scoped.dns_domains = [N(uid="dns", name="dns")]
    exclusion.except_ = "dns"
    with pytest.raises(StaticAddressError, match="NON_STATIC"):
        StaticAddressSets(scoped).resolve(exclusion)


@pytest.mark.parametrize("pair", ["checkpoint_to_fortigate", "checkpoint_to_palo_alto"])
def test_pair_materializes_children_and_group_dependencies(pair):
    from importlib import import_module
    scoped, exclusion = fixture()
    for family in ("address_ranges","dns_domains","wildcard_addresses","dynamic_addresses","updatable_objects"):
        setattr(scoped, family, [])
    scoped.scope_label = "default"
    outer = N(uid="outer", name="outer", members=["e"])
    scoped.groups.append(outer)
    objects = import_module(f"fwmigrate.conversion.{pair}.planning.objects")
    naming = import_module(f"fwmigrate.conversion.{pair}.planning.naming")
    result = objects.plan_objects(scoped, naming.DeterministicNamingRegistry(), "root")
    group = result.by_uid["e"]
    children = [row for row in result.items if row.source_kind == "CPGroupWithExclusionMember"]
    assert len(children) == 2
    assert set(group.dependencies) == {row.key for row in children}
    assert not group.blockers
    assert result.by_uid["outer"].dependencies == (group.key,)
    assert not result.by_uid["outer"].blockers
