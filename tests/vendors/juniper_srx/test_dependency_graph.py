from pathlib import Path

from fwmigrate.vendors.juniper_srx.dependency_graph import (
    build_juniper_dependency_graph,
    dependency_source_identity,
    dependency_target_identity,
)
from fwmigrate.vendors.juniper_srx.source_analysis import extract_juniper_source
from fwmigrate.vendors.juniper_srx.where_used import search_juniper_where_used


FIXTURES = Path(__file__).parents[2] / "fixtures" / "juniper_srx"


def test_dependency_graph_resolves_membership_to_actual_target_paths_transitively():
    analysis = extract_juniper_source((FIXTURES / "coverage_smoke.set").read_text(encoding="utf-8"))
    graph = build_juniper_dependency_graph(analysis.derived.dependencies)

    address = dependency_target_identity("root", "security address-book global address web")
    address_set = dependency_target_identity("root", "security address-book global address-set web-servers")
    policy = dependency_source_identity("root", "security policies", "allow-web")

    assert address_set in graph.traverse(address, direction="reverse")
    assert policy in graph.traverse(address, direction="reverse")
    membership = next(edge for edge in graph.edges if edge.source == address_set and edge.reference == "web")
    policy_reference = next(edge for edge in graph.edges if edge.source == policy and edge.reference == "web-servers")
    assert membership.target == address
    assert policy_reference.target == address_set


def test_resolved_dependency_rows_expose_target_identity_not_source_path():
    analysis = extract_juniper_source((FIXTURES / "coverage_smoke.set").read_text(encoding="utf-8"))
    report = search_juniper_where_used(analysis, "web")
    rows = next(category["rows"] for category in report["categories"]
                if category["key"] == "configured_references")
    policy = next(row for row in rows if row["source_object"] == "allow-web")

    assert policy["target_identity"] == "root|security address-book global address-set web-servers|"
    assert policy["target_identity"] != f"{policy['scope']}|{policy['source_path']}|{policy['source_object']}"
