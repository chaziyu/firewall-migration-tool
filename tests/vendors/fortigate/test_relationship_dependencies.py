from tests.support.fortigate import extract_fortigate_source
import json
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from pathlib import Path

import pytest

from scripts.benchmarks.fortigate_relationships_snapshot import DEFAULT_FIXTURES
from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
from fwmigrate.vendors.fortigate.model.firewall.policy import FGFirewallPolicy
from fwmigrate.vendors.fortigate.model.nat.vip import FGVIP, FGVIPGroup
from fwmigrate.vendors.fortigate.model.nat.vip_ipv6 import FGIPv6VIP, FGIPv6VIPGroup
from fwmigrate.vendors.fortigate.model.objects.address import FGAddress
from tests.support.fortigate import build_relationship_context
from tests.support.fortigate import build_reference_index, collect_broken_references
from tests.support.fortigate import vip_policy_references


REPOSITORY_ROOT = Path(__file__).resolve().parents[3]
CALLBACK_BASELINE = REPOSITORY_ROOT / "scripts/benchmarks/baselines/fortigate_relationships_r5_legacy_callbacks.json"


def _fixture_source(name: str) -> str:
    if name == "r1-managed-switch-topology":
        from scripts.benchmarks.benchmark_fortigate_topology_scaling import make_source

        return make_source(5).replace(
            'set name "bench-switch-0004"', 'set name "bench-switch-0000"', 1,
        ) + '''
config firewall addrgrp
    edit "R1-CYCLE-A"
        set member "R1-CYCLE-B"
    next
    edit "R1-CYCLE-B"
        set member "R1-CYCLE-A"
    next
end
'''
    return (REPOSITORY_ROOT / "tests/fixtures/fortigate" / name).read_text(encoding="utf-8")


def test_occurrences_keep_order_repeats_scope_and_resolution_outcomes(monkeypatch):
    policy = FGFirewallPolicy(
        policy_id=101,
        name="occurrence-check",
        vdom="root",
        srcaddr=["single", "missing", "duplicate", "single", "all"],
    )
    config = FortiGateConfig(
        objects={
            "addresses": [
                FGAddress(name="single", vdom="root"),
                FGAddress(name="duplicate", vdom="root"),
                FGAddress(name="duplicate", vdom="root"),
            ],
        },
        firewall={"firewall_policies": [policy]},
    )
    references = build_reference_index(config)
    context = build_relationship_context(config, references)
    occurrences = [
        item for item in context.occurrences
        if item.source_object is policy and item.source_field == "srcaddr"
    ]

    assert [item.sequence for item in context.occurrences] == list(range(len(context.occurrences)))
    assert [item.reference for item in occurrences] == ["single", "missing", "duplicate", "single", "all"]
    assert all(item.scope.vdom == "root" and item.condition_evidence for item in occurrences)
    assert all(item.source_object is policy for item in occurrences)
    assert [context.resolve_occurrence(item).status.value for item in occurrences] == [
        "Resolved", "Missing", "Ambiguous", "Resolved", "Resolved",
    ]
    assert context.resolve_occurrence(occurrences[-1]).predefined
    records = [record for record in context.records if record.occurrence in occurrences]
    assert [record.resolution.status.value for record in records] == [
        "Resolved", "Missing", "Ambiguous", "Resolved", "Resolved",
    ]
    assert records[0].resolution is records[3].resolution
    assert context.references_from(policy)[0] is records[0]
    assert context.unresolved_occurrences[0][1] is records[1].resolution

    resolved = [item for item in context.resolved_dependencies if item.occurrence in occurrences]
    single = config.objects.addresses[0]
    assert len(resolved) == 2
    assert [item.occurrence.reference for item in context.references_to(single)] == ["single", "single"]
    assert len(context.references_from(policy)) == 2
    assert context.resolution_count == 4
    assert [(item.reference, result.status.value) for item, result in context.unresolved_occurrences] == [
        ("missing", "Missing"),
        ("duplicate", "Ambiguous"),
    ]
    assert [
        item.reference
        for item in context.occurrences_to(
            scope=occurrences[0].scope,
            name="single",
            kinds=occurrences[0].allowed_kinds,
        )
    ] == ["single", "single"]
    with pytest.raises(ValueError, match="options are not supported"):
        context.resolve_query(
            scope=occurrences[0].scope,
            name="single",
            kinds=occurrences[0].allowed_kinds,
            options=(("visibility", "global"),),
        )

    original_resolve = references.resolve
    query_calls = 0

    def counted_resolve(self, **kwargs):
        nonlocal query_calls
        query_calls += 1
        return original_resolve(**kwargs)

    monkeypatch.setattr(type(references), "resolve", counted_resolve)
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(
            lambda _: context.resolve_query(
                scope=occurrences[0].scope,
                name="concurrent-missing",
                kinds=occurrences[0].allowed_kinds,
            ),
            range(16),
        ))
    assert all(item is results[0] for item in results)
    assert query_calls == 1
    assert context.resolution_count == 5

    copied_context = deepcopy(context)
    assert copied_context is not context
    assert copied_context.references is not context.references
    assert copied_context.occurrences[0].source_object is not context.occurrences[0].source_object

    callback_inputs = []
    findings = collect_broken_references(
        config,
        index=references,
        context=context,
        on_reference=lambda vdom, name: callback_inputs.append((vdom, name)),
    )
    expected_callback = [
        (item.source_vdom, item.reference)
        for item in context.occurrences
        if item.callback_enabled
    ]
    assert callback_inputs == expected_callback
    assert [(item.reference, item.resolution_status) for item in findings] == [
        ("missing", "Missing"),
        ("duplicate", "Ambiguous"),
    ]


def test_legacy_on_reference_callback_sequence_matches_all_r1_fixtures():
    baseline = json.loads(CALLBACK_BASELINE.read_text(encoding="utf-8"))
    for fixture_name in DEFAULT_FIXTURES:
        config = extract_fortigate_source(_fixture_source(fixture_name)).config
        context = build_relationship_context(config)
        assert all(item.source_object is not None for item in context.occurrences), fixture_name
        assert all(
            item.source_parent_object is not None
            for item in context.occurrences
            if item.source_kind in {"sdwan_member", "sdwan_health_check", "sdwan_rule", "managed_switch_port"}
        ), fixture_name
        assert all(
            item.source_parent_identity is not None
            for item in context.occurrences
            if item.source_kind in {"sdwan_member", "sdwan_health_check", "sdwan_rule", "managed_switch_port"}
            and item.source_parent_object is not None
        ), fixture_name
        actual = [
            [item.source_vdom, item.reference]
            for item in context.occurrences
            if item.callback_enabled
        ]
        assert actual == baseline["fixtures"][fixture_name], fixture_name


def test_vip_consumers_use_resolved_reverse_group_traversal():
    config = FortiGateConfig(
        nat={
            "vips": [
                FGVIP(name="vip-a", vdom="root"),
                FGVIP(name="vip-b", vdom="root"),
                FGVIP(name="vip-duplicate", vdom="root"),
                FGVIP(name="vip-duplicate", vdom="root"),
                FGIPv6VIP(name="v6-public", vdom="root"),
            ],
            "vip_groups": [
                FGVIPGroup(name="root-group", vdom="root", members=["left", "right", "vip-a", "missing", "vip-duplicate"]),
                FGVIPGroup(name="left", vdom="root", members=["vip-a", "root-group"]),
                FGVIPGroup(name="right", vdom="root", members=["vip-a"]),
                FGVIPGroup(name="ambiguous-target", vdom="root", members=["vip-duplicate"]),
                FGIPv6VIPGroup(name="v6-group", vdom="root", members=["v6-public"]),
            ],
        },
        firewall={
            "firewall_policies": [
                FGFirewallPolicy(policy_id=9, name="nested", vdom="root", dstaddr=["root-group"]),
                FGFirewallPolicy(policy_id=2, name="direct-and-diamond", vdom="root", dstaddr=["vip-a", "left", "right"]),
                FGFirewallPolicy(policy_id=7, name="ambiguous-child", vdom="root", dstaddr=["ambiguous-target"]),
                FGFirewallPolicy(policy_id=8, name="ambiguous-direct", vdom="root", dstaddr=["vip-duplicate"]),
                FGFirewallPolicy(policy_id=11, name="ipv6", vdom="root", dstaddr6=["v6-group"]),
                FGFirewallPolicy(policy_id=12, name="wrong-vdom", vdom="branch", dstaddr=["vip-a"]),
            ],
        },
    )
    references = build_reference_index(config)
    context = build_relationship_context(config, references)

    expected = {
        ("root", "ipv4", "vip-a"): (9, 2),
        ("root", "ipv6", "v6-public"): (11,),
    }
    assert vip_policy_references(config, references, context) == expected
    graph = context._graph_views["vip_policy_references"]
    assert vip_policy_references(config, references, context) == expected
    assert context._graph_views["vip_policy_references"] is graph
    assert context._graph_views["vip_policy_references"].graph.memory_usage_bytes() > 0
