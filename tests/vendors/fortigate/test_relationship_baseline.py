"""Deterministic R1 relationship and report fingerprints for synthetic fixtures."""

import json
from pathlib import Path

from scripts.benchmarks.fortigate_relationships_snapshot import build_snapshot


ROOT = Path(__file__).resolve().parents[3]
BASELINE = ROOT / "docs/baselines/fortigate_relationships_r1_snapshot.json"
INVENTORY = ROOT / "docs/baselines/fortigate_relationships_r1_inventory.json"
METRICS = ROOT / "docs/baselines/fortigate_relationships_r1_metrics.json"
R8_METRICS = ROOT / "docs/baselines/fortigate_relationships_r8_metrics.json"


def test_relationship_snapshot_matches_pinned_baseline():
    expected = json.loads(BASELINE.read_text(encoding="utf-8"))
    assert build_snapshot(ROOT) == expected


def test_relationship_snapshot_covers_all_reference_kinds_and_public_surfaces():
    snapshot = json.loads(BASELINE.read_text(encoding="utf-8"))
    fixtures = snapshot["fixtures"]
    assert len(fixtures) >= 4
    assert all(len(item["reference_kinds"]) == 67 for item in fixtures.values())
    assert any(item["broken_references"] for item in fixtures.values())
    assert any(item["fsso_evidence"] for item in fixtures.values())
    assert all(item["interface_topology"] is not None for item in fixtures.values())
    assert all(item["source_coverage"] for item in fixtures.values())
    assert all(item["web_report"]["fingerprint"] for item in fixtures.values())
    assert all(
        item["excel"]["fast"]["sheets"] and item["excel"]["full"]["sheets"]
        for item in fixtures.values()
    )
    assert all(item["conversion_fingerprint"] for item in fixtures.values())


def test_relationship_inventory_records_rules_consumers_and_special_resolution():
    inventory = json.loads(INVENTORY.read_text(encoding="utf-8"))
    assert inventory["status"] == "complete_source_inventory"
    assert len(inventory["reference_kinds"]) == 67
    assert all(
        item["registration_status"] != "unregistered"
        for item in inventory["reference_kinds"]
    )
    assert (
        next(
            item
            for item in inventory["reference_kinds"]
            if item["name"] == "SDWAN_HEALTH_CHECK_SLA"
        )["registration_status"]
        == "parent_scoped_special_resolver"
    )
    assert len(inventory["broken_reference_check_sites"]) == 90
    assert len(inventory["reference_consumers"]) >= 30
    assert "addrgrp_member" in inventory["graph_contracts"]["where_used"]["edge_types"]
    assert (
        "group_membership"
        in inventory["graph_contracts"]["policy_lookup"]["edge_types"]
    )


def test_relationship_benchmark_records_scale_and_graph_work_counts():
    metrics = json.loads(METRICS.read_text(encoding="utf-8"))
    expected_cases = {"1x", "2x", "4x", "8x"}
    assert set(metrics["cases"]) == expected_cases
    assert set(metrics["separate_group_depth_and_fanout_stress"]) == {"depth", "fanout"}
    for cases in (
        metrics["cases"],
        *metrics["separate_group_depth_and_fanout_stress"].values(),
    ):
        assert set(cases) == expected_cases
        for case in cases.values():
            assert case["warmups"] == 2
            assert case["measured_runs"] == 7
            assert case["counts"]["where_used_graph_builds"] == 1
            assert case["native_graph_memory_bytes"] > 0


def test_relationship_benchmark_builds_exact_scope_vdom_workload():
    from scripts.benchmarks.benchmark_fortigate_relationships import make_source
    from fwmigrate.vendors.fortigate.extraction.extractor import (
        extract_fortigate_config,
    )
    from fwmigrate.vendors.fortigate.parser import parse_fortigate_config

    source = make_source(ROOT, 2, group_shape="vdom")
    config = extract_fortigate_config(parse_fortigate_config(source)).config
    assert {item.vdom for item in config.objects.addresses} == {
        f"tenant-{index:04d}" for index in range(16)
    }
    assert len(config.firewall.firewall_policies) == 16


def test_relationship_benchmark_has_isolated_address_sdwan_and_switch_workloads():
    from scripts.benchmarks.benchmark_fortigate_relationships import make_source
    from fwmigrate.vendors.fortigate.extraction.extractor import (
        extract_fortigate_config,
    )
    from fwmigrate.vendors.fortigate.parser import parse_fortigate_config

    def extract(shape):
        source = make_source(ROOT, 1, group_shape=shape)
        return extract_fortigate_config(parse_fortigate_config(source)).config

    address_policy = extract("address_policy")
    assert sum(item.name.startswith("bench-address-") for item in address_policy.objects.addresses) == 8
    assert sum(item.name.startswith("bench-policy-") for item in address_policy.firewall.firewall_policies) == 8
    assert not address_policy.switching.managed_switches
    assert sum(len(item.members) for item in address_policy.network.sdwan_settings) == 0

    sdwan = extract("sdwan")
    assert sum(len(item.members) for item in sdwan.network.sdwan_settings) == 8
    assert not sdwan.switching.managed_switches

    switches = extract("switch")
    assert len(switches.switching.managed_switches) == 8
    assert sum(len(item.ports) for item in switches.switching.managed_switches) == 80


def test_ipam_pool_resolution_uses_parent_scoped_analysis_index():
    from fwmigrate.vendors.fortigate.model.network.ipam import (
        FGIPAMPool,
        FGSystemIPAM,
    )
    from fwmigrate.vendors.fortigate.relationships.dependencies import RelationshipContext
    from fwmigrate.vendors.fortigate.relationships.references import (
        ReferenceIndex,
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


def test_r8_metrics_record_clean_repeated_workloads_and_index_effects():
    metrics = json.loads(R8_METRICS.read_text(encoding="utf-8"))
    expected_scales = {"1x", "2x", "4x", "8x"}
    assert metrics["source_revision"].startswith("933a225")
    assert metrics["working_tree_dirty"] is False
    assert len(metrics["raw_clean_runs"]) == 2
    assert all(not run["working_tree_dirty"] for run in metrics["raw_clean_runs"])
    assert set(metrics["isolated_scaling"]) == {"address_policy", "sdwan", "switch"}
    assert all(set(item["scales"]) == expected_scales for item in metrics["isolated_scaling"].values())
    assert metrics["fsso_index_comparison"]["speedup_by_scale"]["8x"]["speedup"] > 15
    assert metrics["ipam_index_comparison"]["8x"]["candidate_visits_linear"] == 4096
    assert metrics["ipam_index_comparison"]["8x"]["candidate_visits_indexed"] == 64
    assert metrics["managed_switch_vlan_cache_comparison"]["scales"]["8x"]["edge_count"] == 2816
    assert all(
        case["counts"]["where_used_graph_builds"] == 1
        for run in metrics["raw_clean_runs"]
        for case in run["cases"].values()
    )


def test_managed_switch_vlan_resolution_is_cached_per_vdom_and_name(monkeypatch):
    from scripts.benchmarks.benchmark_fortigate_relationships import make_source
    from fwmigrate.vendors.fortigate.extraction.extractor import (
        extract_fortigate_config,
    )
    from fwmigrate.vendors.fortigate.parser import parse_fortigate_config
    from fwmigrate.vendors.fortigate.relationships.references import build_reference_index
    from fwmigrate.vendors.fortigate.relationships.topology.context import (
        build_topology_context,
    )
    from fwmigrate.vendors.fortigate.relationships.topology import managed_switches

    config = extract_fortigate_config(
        parse_fortigate_config(make_source(ROOT, 1, group_shape="switch"))
    ).config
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


def test_r2_canonical_topology_modules_share_compatibility_exports():
    from fwmigrate.vendors.fortigate.derived import (
        FSSOGroupEvidence as DerivedFSSOGroupEvidence,
    )
    from fwmigrate.vendors.fortigate.relationships.identity import (
        FSSOGroupEvidence,
        build_fsso_group_evidence,
    )
    from fwmigrate.vendors.fortigate.relationships.interface_topology import (
        build_interface_topology as legacy_interface_builder,
    )
    from fwmigrate.vendors.fortigate.relationships.managed_switch_topology import (
        build_managed_switch_topology as legacy_switch_builder,
    )
    from fwmigrate.vendors.fortigate.relationships.topology.interfaces import (
        build_interface_topology as interface_builder,
    )
    from fwmigrate.vendors.fortigate.relationships.topology.managed_switches import (
        build_managed_switch_topology as switch_builder,
    )
    from fwmigrate.vendors.fortigate.relationships.topology.sdwan import (
        resolve_sdwan_member_zone,
    )
    from fwmigrate.vendors.fortigate.relationships.sdwan import (
        resolve_sdwan_member_zone as legacy_sdwan_resolver,
    )

    assert legacy_interface_builder is interface_builder
    assert legacy_switch_builder is switch_builder
    assert legacy_sdwan_resolver is resolve_sdwan_member_zone
    assert DerivedFSSOGroupEvidence is FSSOGroupEvidence
    assert callable(build_fsso_group_evidence)
