import json

from fwmigrate.vendors.juniper_srx.source_analysis import extract_juniper_source
from fwmigrate.vendors.juniper_srx.where_used import search_juniper_where_used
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
