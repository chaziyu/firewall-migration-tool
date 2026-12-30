"""Fail-closed conversion checks for unsafe output and bounded execution."""

import json
from types import SimpleNamespace as N

import pytest

from fwmigrate.application.errors import ConflictError
from fwmigrate.conversion.builtin import register_builtin_conversion_pairs
from fwmigrate.conversion.cache import ConversionCache
from fwmigrate.conversion.checkpoint_address_sets import StaticAddressError, StaticAddressSets
from fwmigrate.conversion.cisco_asa_to_fortigate.design.dependencies import (
    propagate_dependency_blocks, topological_order_items,
)
from fwmigrate.conversion.cisco_asa_to_fortigate.models import PlannedItem, PlanningStatus, ValidationStatus
from fwmigrate.conversion.engine import ConversionEngine
from fwmigrate.conversion.interval_partition import compare_ordered
from fwmigrate.conversion.registry import conversion_pairs
from fwmigrate.source_reporting.builtin import register_builtin_source_reporters
from tests.support.conversion import conversion_entry, cp_bundle


@pytest.mark.parametrize("pair", ["checkpoint_to_fortigate", "checkpoint_to_palo_alto"])
def test_unsupported_conversion_blocks_export(pair):
    register_builtin_conversion_pairs()
    register_builtin_source_reporters()
    # Without verified traffic scope, full conversion must not emit commands.
    entry = conversion_entry("checkpoint", json.dumps(cp_bundle()).encode(), "cp.json")
    engine = ConversionEngine(cache=ConversionCache())
    full = engine.convert(entry, pair_id=pair, scope="full")
    assert not full.output.commands
    assert any(d["severity"] == "error" for d in full.result["diagnostics"])
    with pytest.raises(ConflictError, match="No converted commands"):
        engine.export(full.conversion_id, expected_revision=full.revision, export_format="commands")

    # An explicit object-only request may still export verified objects.
    scoped = engine.convert(entry, pair_id=pair, scope="addresses")
    assert scoped.output.commands
    assert scoped.output.is_partial


def test_dependency_failure_propagation():
    addr = PlannedItem("addr:A", "address", "firewall address", ("A",), None, "A", "root",
                       validation_status=ValidationStatus.BLOCKED)
    grp = PlannedItem("grp:G", "addrgrp", "firewall addrgrp", ("G",), None, "G", "root",
                      dependencies=("addr:A",))
    deny_rule = PlannedItem("pol:1", "policy", "firewall policy", ("acl#1",), None, "1", "root",
                            planning_status=PlanningStatus.UNSUPPORTED,
                            validation_status=ValidationStatus.BLOCKED)
    permit_rule = PlannedItem("pol:2", "policy", "firewall policy", ("acl#2",), None, "2", "root",
                              semantic_dependencies=("pol:1",))
    propagated = propagate_dependency_blocks(topological_order_items((grp, addr, deny_rule, permit_rule)))
    by_id = {item.item_id: item for item in propagated}
    assert by_id["grp:G"].validation_status is ValidationStatus.DEPENDENCY_BLOCKED
    assert by_id["pol:2"].validation_status is ValidationStatus.SEMANTIC_BLOCKED


def test_policy_equivalence_fail_closed():
    domain = ((0, 15), (0, 15))
    deny = (((4, 5), (4, 5)), "deny")
    permit = (domain, "allow")
    original = (deny, permit)
    assert compare_ordered(domain, original, original, left_default="deny",
                           right_default="deny", complete=True).status == "equivalent"
    changed = compare_ordered(domain, original, (permit, deny), left_default="deny",
                              right_default="deny", complete=True)
    assert changed.status == "different"
    assert (changed.left_label, changed.right_label) == ("deny", "allow")
    assert compare_ordered(domain, original, original, left_default="deny",
                           right_default="deny", complete=False).status == "unknown"


def test_conversion_work_limits():
    network = N(uid="n", name="network", subnet4="10.0.0.0", mask_length4=24)
    host = N(uid="h", name="host", ipv4_address="10.0.0.5")
    group = N(uid="g", name="group", members=["n"])
    exclusion = N(uid="e", name="exclusion", include="g", except_="h")
    scoped = N(networks=[network], hosts=[host], groups=[group], groups_with_exclusion=[exclusion])
    proof = StaticAddressSets(scoped)
    proof.work = 0
    with pytest.raises(StaticAddressError, match="WORK_LIMIT"):
        proof.resolve(exclusion)
    exclusion.except_ = "e"
    with pytest.raises(StaticAddressError, match="CYCLE"):
        StaticAddressSets(scoped).resolve(exclusion)

    domain = ((0, 15),)
    rules = ((((1, 2),), "allow"),)
    assert compare_ordered(domain, rules, rules, left_default="deny", right_default="deny",
                           complete=True, max_operations=1).status == "unknown"

def test_unknown_conversion_pair_fails_closed():
    register_builtin_conversion_pairs()
    with pytest.raises(KeyError, match="not supported"):
        conversion_pairs.get_pair("unsupported_to_unsupported")
