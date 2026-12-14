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

import json

from fwmigrate.web import create_app


SOURCE = """set security address-book global address web 192.0.2.10/32
set security address-book global address-set web-servers address web
set security policies from-zone trust to-zone untrust policy allow-web match source-address web-servers
set security policies from-zone trust to-zone untrust policy allow-web then permit
set security flow tcp-session no-syn-check
"""


def test_where_used_resolves_address_set_and_policy_references_with_context():
    analysis = extract_juniper_source(SOURCE)
    result = search_juniper_where_used(analysis, "192.0.2.10")
    categories = {item["key"]: item["rows"] for item in result["categories"]}

    assert result["query_type"] == "ip"
    assert any(row["name"] == "web" for row in categories["objects_and_sets"])
    assert any(row["name"] == "web-servers" and "contains referenced member" in row["match_reason"]
               for row in categories["objects_and_sets"])
    assert any(row["source_object"] == "allow-web" and row["reference"] == "web-servers"
               for row in categories["configured_references"])


def test_where_used_endpoint_accepts_juniper_and_keeps_secrets_out_of_response():
    client = create_app({"TESTING": True}).test_client()
    response = client.post("/api/source/where-used", json={
        "source_vendor": "juniper_srx",
        "source": {"vendor": "juniper_srx", "source_text": SOURCE +
                   "set security ike policy ike1 pre-shared-key ascii-text NEVER_RETURN_THIS\n"},
        "query": "web",
    })

    assert response.status_code == 200
    body = response.get_json()
    assert body["success"] is True
    assert body["vendor"] == "juniper_srx"
    assert any(row["source_object"] == "allow-web"
               for category in body["categories"] for row in category["rows"]
               if category["key"] == "configured_references")
    assert "NEVER_RETURN_THIS" not in json.dumps(body)


def test_where_used_supports_ipv6_address_queries():
    analysis = extract_juniper_source(
        "set security address-book global address v6 2001:db8:1::5/128\n"
    )
    result = search_juniper_where_used(analysis, "2001:db8::/32")

    assert result["query_type"] == "cidr"
    assert any(row["name"] == "v6" for row in result["categories"][0]["rows"])


def test_where_used_matches_ipv4_addresses_inside_configured_ranges():
    analysis = extract_juniper_source(
        "set security address-book global address pool range-address 192.0.2.1 to 192.0.2.10\n"
    )
    result = search_juniper_where_used(analysis, "192.0.2.8")

    assert any(row["name"] == "pool" and row["match_reason"] == "range: contained in subnet/range"
               for row in result["categories"][0]["rows"])


def test_where_used_expands_application_sets_and_reports_policy_use():
    source = "\n".join((
        "set applications application web-service protocol tcp",
        "set applications application-set internal-apps application web-service",
        "set security policies from-zone trust to-zone untrust policy app-policy match application internal-apps",
    ))
    analysis = extract_juniper_source(source)
    result = search_juniper_where_used(analysis, "web-service")
    categories = {item["key"]: item["rows"] for item in result["categories"]}

    assert any(row["name"] == "internal-apps" and "contains referenced member" in row["match_reason"]
               for row in categories["objects_and_sets"])
    assert any(row["source_object"] == "app-policy" and row["reference"] == "internal-apps"
               for row in categories["configured_references"])
