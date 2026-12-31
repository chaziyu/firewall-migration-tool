"""Relationship semantics and scoped resolution regression checks."""
from tests.support.fortigate import extract_fortigate_source

import json
from pathlib import Path

from scripts.benchmarks.fortigate_relationships_snapshot import _fingerprint, build_snapshot, semantic_snapshot


ROOT = Path(__file__).resolve().parents[3]
BASELINE = ROOT / "scripts/benchmarks/baselines/fortigate_relationships_r1_snapshot.json"


def test_relationship_snapshot_matches_pinned_baseline():
    expected = json.loads(BASELINE.read_text(encoding="utf-8"))
    actual = build_snapshot(ROOT)
    delta = json.loads(BASELINE.with_name("fortigate_relationships_r2_safety_delta.json").read_text(encoding="utf-8"))
    for name, change in delta["cases"].items():
        old = expected["fixtures"][name]["conversion"]
        new = actual["fixtures"][name]["conversion"]
        assert _fingerprint(old) == change["before"]
        assert _fingerprint(new) == change["after"]
        for item in old["items"]:
            if item["collection"] == "security_rules" and item["source_policy_id"] in change["policy_ids"]:
                item["warnings"].insert(0, "policy status is unverified and requires manual review")
        expected["fixtures"][name]["conversion_fingerprint"] = _fingerprint(old)
    # Native memory estimates depend on the C++ ABI and container capacity.
    assert all(item['address_group_graph']['memory_bytes'] > 0 for item in actual['fixtures'].values())
    assert semantic_snapshot(actual) == semantic_snapshot(expected)


def test_ipam_pool_resolution_uses_parent_scoped_analysis_index():
    from fwmigrate.vendors.fortigate.model.network.ipam import (
        FGIPAMPool,
        FGSystemIPAM,
    )
    from fwmigrate.vendors.fortigate.relationships.dependencies import RelationshipContext
    from fwmigrate.vendors.fortigate.relationships.references import (
        ReferenceIndex,
    )
    from fwmigrate.vendors.fortigate.relationships.references.ipam import (
        build_ipam_pool_index,
        resolve_ipam_pool,
    )

    ipam = FGSystemIPAM(
        vdom="root",
        pools=[FGIPAMPool(name="pool-a"), FGIPAMPool(name="pool-a"), FGIPAMPool(name="pool-b")],
    )
    other_ipam = FGSystemIPAM(
        vdom="tenant-a",
        pools=[FGIPAMPool(name="pool-a")],
    )
    context = RelationshipContext(ReferenceIndex())
    index = context.ipam_pool_index(ipam)

    assert context.ipam_pool_index(ipam) is index
    assert context.ipam_pool_index(other_ipam) is not index
    assert resolve_ipam_pool(ipam, "pool-a", index=index) == "AMBIGUOUS"
    assert resolve_ipam_pool(ipam, "pool-b", index=index) == "MATCHED"
    assert resolve_ipam_pool(ipam, "missing", index=index) == "Missing from source (backup may be incomplete)"
    assert resolve_ipam_pool(other_ipam, "pool-a", index=build_ipam_pool_index(other_ipam)) == "MATCHED"


def test_managed_switch_vlan_resolution_is_cached_per_vdom_and_name(monkeypatch):
    from scripts.benchmarks.benchmark_fortigate_relationships import make_source
    from tests.support.fortigate import build_reference_index
    from fwmigrate.vendors.fortigate.relationships.topology.context import (
        build_topology_context,
    )
    from fwmigrate.vendors.fortigate.relationships.topology import managed_switches

    config = extract_fortigate_source(make_source(ROOT, 1, group_shape="switch")).config
    references = build_reference_index(config)
    topology_context = build_topology_context(config)
    original = managed_switches.resolve_scoped_reference
    resolved_keys = []

    def count_resolution(index, *, kind, vdom, name):
        resolved_keys.append((vdom, name))
        return original(index, kind=kind, vdom=vdom, name=name)

    monkeypatch.setattr(managed_switches, "resolve_scoped_reference", count_resolution)
    topology = managed_switches.build_managed_switch_topology(
        config, references, topology_context=topology_context
    )

    assert len(resolved_keys) == len(set(resolved_keys)) == 32
    assert len(topology.ports) == 80
    assert len(topology.edges) == 352
