from __future__ import annotations

import sys

import pytest

from fwmigrate.analysis.objects.reference_graph import ReferenceGraphIndex, build_graph
from fwmigrate.infrastructure.cache.analysis_cache import AnalysisCache
from fwmigrate.vendors.fortigate.model.source import FGAddress, FGAddressGroup, FGConfig, FGPolicy
from fwmigrate.vendors.fortigate.where_used import search_fortigate_where_used
from fwmigrate.vendors.palo_alto.model.source import (
    PANAddress,
    PANAddressGroup,
    PANOSConfig,
    PANSecurityRule,
)
from fwmigrate.vendors.palo_alto.source_model import PANScope
from fwmigrate.vendors.palo_alto.where_used import search_paloalto_where_used


@pytest.fixture(params=["required", "off"])
def native_mode(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> str:
    mode = request.param
    monkeypatch.setenv("FWMIGRATE_NATIVE_MODE", mode)
    return mode


def test_reference_graph_forward_reverse_and_dependencies(native_mode: str) -> None:
    nodes = [
        ("v1:pol1", "v1", "policy", "pol1", True),
        ("v1:grp_outer", "v1", "address_group", "grp_outer", True),
        ("v1:grp_inner", "v1", "address_group", "grp_inner", True),
        ("v1:addr_a", "v1", "address", "addr_a", True),
        ("v2:addr_a", "v2", "address", "addr_a", True),
    ]
    edges = [
        ("v1:pol1", "v1:grp_outer", "policy_source", "srcaddr", "resolved"),
        ("v1:grp_outer", "v1:grp_inner", "group_membership", "members", "resolved"),
        ("v1:grp_inner", "v1:addr_a", "group_membership", "members", "resolved"),
        ("v1:grp_inner", "v1:missing", "group_membership", "members", "unresolved"),
        ("v1:grp_outer", "v1:addr_excluded", "group_exclusion", "exclude_members", "resolved"),
    ]
    graph = build_graph(nodes, edges)
    if native_mode == "required":
        assert graph.is_native is True
    else:
        assert graph.is_native is False

    refs = graph.get_references(["v1:grp_outer", "v1:grp_inner", "unknown"])
    assert refs[0] == [
        ("v1:grp_inner", "group_membership", "members", "resolved"),
        ("v1:addr_excluded", "group_exclusion", "exclude_members", "resolved"),
    ]
    assert refs[1] == [
        ("v1:addr_a", "group_membership", "members", "resolved"),
        ("v1:missing", "group_membership", "members", "unresolved"),
    ]
    assert refs[2] == []

    rev = graph.get_reverse_references(["v1:addr_a", "v2:addr_a", "v1:missing"])
    assert rev[0] == [("v1:grp_inner", "group_membership", "members", "resolved")]
    assert rev[1] == []  # Cross-scope boundary preserved
    assert rev[2] == [("v1:grp_inner", "group_membership", "members", "unresolved")]

    # Forward & reverse transitive dependencies
    assert graph.get_dependencies(["v1:pol1"], direction="forward") == [
        ["v1:grp_outer", "v1:grp_inner", "v1:addr_excluded", "v1:addr_a", "v1:missing"]
    ]
    assert graph.get_dependencies(
        ["v1:addr_a"],
        direction="reverse",
        edge_types=("group_membership", "policy_source"),
    ) == [["v1:grp_inner", "v1:grp_outer", "v1:pol1"]]

    # Exclusion edge filtered out when requesting group_membership only
    assert graph.get_dependencies(
        ["v1:addr_excluded"],
        direction="reverse",
        edge_types=("group_membership",),
    ) == [[]]

    assert graph.memory_usage_bytes() > 0
    assert sys.getsizeof(graph) >= graph.memory_usage_bytes()


def test_reference_graph_cycle_detection_and_deep_chain(native_mode: str) -> None:
    nodes = ["a", "b", "c", "self", "leaf"]
    edges = [
        ("a", "b", "group_membership", "members", "resolved"),
        ("b", "c", "group_membership", "members", "resolved"),
        ("c", "a", "group_membership", "members", "resolved"),
        ("self", "self", "group_membership", "members", "resolved"),
        ("a", "leaf", "group_membership", "members", "resolved"),
    ]
    graph = build_graph(nodes, edges)
    cycles = graph.detect_cycles()
    cycle_sets = {frozenset(c) for c in cycles}
    assert frozenset({"a", "b", "c"}) in cycle_sets
    assert frozenset({"self"}) in cycle_sets
    assert all("leaf" not in c for c in cycles)

    # Deep chain > Python recursion limit (2000 nodes)
    deep_nodes = [f"n{i}" for i in range(2000)]
    deep_edges = [(f"n{i}", f"n{i+1}", "group_membership", "members", "resolved") for i in range(1999)]
    deep_graph = build_graph(deep_nodes, deep_edges)
    assert deep_graph.detect_cycles() == []
    deps = deep_graph.get_dependencies(["n1999"], direction="reverse")
    assert len(deps[0]) == 1999
    assert deps[0][-1] == "n0"


def test_analysis_cache_accounts_for_native_reference_graph_bytes() -> None:
    nodes = [f"obj_{i}" for i in range(200)]
    edges = [(f"obj_{i}", f"obj_{i+1}", "group_membership", "members", "resolved") for i in range(199)]
    graph = ReferenceGraphIndex.build(nodes, edges)
    native_bytes = graph.memory_usage_bytes()
    assert native_bytes > 0

    cache = AnalysisCache(max_entries=10, max_bytes=10_000_000)
    cache.get_or_load("fortigate", "d1", lambda: graph)
    assert cache.stats()["estimated_bytes"] >= native_bytes


def test_fortigate_where_used_parity_with_nested_and_cyclic_groups(monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = FGConfig(
        addresses=[
            FGAddress(name="web-1", vdom="v1", subnet="10.1.1.10/32"),
            FGAddress(name="web-1", vdom="v2", subnet="10.2.2.10/32"),
        ],
        address_groups=[
            FGAddressGroup(name="grp-inner", vdom="v1", members=["web-1", "grp-outer"]),
            FGAddressGroup(name="grp-outer", vdom="v1", members=["grp-inner"]),
            FGAddressGroup(name="grp-v2", vdom="v2", members=["web-1"]),
        ],
        policies=[
            FGPolicy(policy_id=10, name="allow-web", vdom="v1", srcaddr=["grp-outer"], dstaddr=["all"]),
            FGPolicy(policy_id=20, name="allow-v2", vdom="v2", srcaddr=["grp-v2"], dstaddr=["all"]),
        ],
    )

    monkeypatch.setenv("FWMIGRATE_NATIVE_MODE", "required")
    native_res = search_fortigate_where_used(cfg, "10.1.1.10")
    monkeypatch.setenv("FWMIGRATE_NATIVE_MODE", "off")
    py_res = search_fortigate_where_used(cfg, "10.1.1.10")

    assert native_res == py_res
    policy_cat = next(c for c in native_res["categories"] if c["key"] == "policies")
    assert [p["name"] for p in policy_cat["rows"]] == ["allow-web"]


def test_palo_alto_where_used_parity_with_shared_and_vsys_scope(monkeypatch: pytest.MonkeyPatch) -> None:
    shared_scope = PANScope(kind="shared", name="shared")
    vsys1 = PANScope(kind="vsys", name="vsys1")
    vsys2 = PANScope(kind="vsys", name="vsys2")
    cfg = PANOSConfig(
        addresses=[
            PANAddress(name="shared-srv", scope=shared_scope, ip_netmask="10.50.0.10/32", source_path="shared/address"),
            PANAddress(name="vsys2-srv", scope=vsys2, ip_netmask="10.50.0.20/32", source_path="vsys2/address"),
        ],
        address_groups=[
            PANAddressGroup(name="grp-v1", scope=vsys1, static_members=["shared-srv"], source_path="vsys1/address-group"),
            PANAddressGroup(name="grp-v2", scope=vsys2, static_members=["vsys2-srv"], source_path="vsys2/address-group"),
        ],
        security_rules=[
            PANSecurityRule(name="allow-v1", scope=vsys1, source=["grp-v1"], destination=["any"], source_path="vsys1/security"),
            PANSecurityRule(name="allow-v2", scope=vsys2, source=["grp-v2"], destination=["any"], source_path="vsys2/security"),
        ],
    )

    monkeypatch.setenv("FWMIGRATE_NATIVE_MODE", "required")
    native_res = search_paloalto_where_used(cfg, "10.50.0.10")
    monkeypatch.setenv("FWMIGRATE_NATIVE_MODE", "off")
    py_res = search_paloalto_where_used(cfg, "10.50.0.10")

    assert native_res == py_res
    policy_cat = next(c for c in native_res["categories"] if c["key"] == "policies")
    assert [p["name"] for p in policy_cat["rows"]] == ["allow-v1"]
