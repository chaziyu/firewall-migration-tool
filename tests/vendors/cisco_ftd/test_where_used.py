from types import SimpleNamespace

from fwmigrate.vendors.cisco_ftd.model import (
    CiscoFTDAccessControlPolicy, CiscoFTDAccessControlRule, CiscoFTDConfig,
    CiscoFTDNativeResource, CiscoFTDNetworkAddress, CiscoFTDNetworkGroup,
    CiscoFTDPortObjectGroup, CiscoFTDProtocolPortObject, CiscoFTDReference,
)
from fwmigrate.vendors.cisco_ftd.derived import build_ftd_derived_views
from fwmigrate.vendors.cisco_ftd.where_used import FTDSearchIndex


def record(ident, name, domain="domain-a"):
    return dict(source_id=ident, name=name, source_plane="fmc-backup",
                source_context="archive:1/revision:368", domain_id=domain)


def ref(ident):
    return CiscoFTDReference(source_id=ident)


def test_scoped_search_uses_confirmed_nested_references_and_typed_values():
    address = CiscoFTDNetworkAddress(**record("addr", "v6"), address_type="Network", value="2001:db8::/64")
    other = CiscoFTDNetworkAddress(**record("other", "other", "domain-b"), value="2001:db8::1")
    group = CiscoFTDNetworkGroup(**record("group", "nested"), members=[ref("addr"), ref("cycle")])
    cycle = CiscoFTDNetworkGroup(**record("cycle", "cycle"), members=[ref("group")])
    rule = CiscoFTDAccessControlRule(**record("rule", "Allow"), position=7, source_networks=[ref("group")])
    policy = CiscoFTDAccessControlPolicy(**record("policy", "ACP"), rules=[rule])
    tcp = CiscoFTDProtocolPortObject(**record("tcp", "web"), protocol="TCP", port=440, end_port=443)
    icmp = CiscoFTDProtocolPortObject(**record("icmp", "echo"), protocol="ICMP", icmp_type=443)
    services = CiscoFTDPortObjectGroup(**record("services", "web group"), members=[ref("tcp")])
    url = CiscoFTDNativeResource(**record("url", "wildcard"), source_attributes={"resource_type": "URLObject"},
                                raw_extra={"entries": ["*.example.org"]})
    config = CiscoFTDConfig(source_plane="fmc-backup", network_addresses=[address, other],
                            network_groups=[group, cycle], access_control_policies=[policy],
                            protocol_port_objects=[tcp, icmp], port_object_groups=[services],
                            native_resources=[url], source_metadata={"archived_device_evidence": {
                                "identity_status": "CANDIDATE", "device_uuid_candidate": "device-a",
                                "interface_records": [{"device_uuid": "device-a", "domain_uuid": "domain-a"}],
                            }})
    derived = build_ftd_derived_views(config)
    index = FTDSearchIndex(config, derived)

    def names(query):
        return {row["name"] for row in index.search(query)["categories"][0]["rows"]}

    assert names("2001:db8::1") == {"v6", "nested", "cycle", "Allow"}
    assert names("tcp/443") == {"web", "web group"}
    assert names("udp/443") == set()
    assert "*.example.org" in {row["value"] for row in index.search("*.example.org")["categories"][0]["rows"]}
    assert index.search("2001:db8::1")["total_matches"] == 4
    rows = index.search("Allow")["categories"][0]["rows"]
    assert rows[0]["position"] == 7
    assert rows[0]["navigation"] == {"section": "policies", "id": "rule"}


def test_ambiguous_or_foreign_edges_do_not_create_usage():
    address = CiscoFTDNetworkAddress(**record("a", "host"), value="192.0.2.1")
    group = CiscoFTDNetworkGroup(**record("g", "foreign", "domain-b"), members=[ref("a")])
    config = CiscoFTDConfig(network_addresses=[address], network_groups=[group])
    index = FTDSearchIndex(config, build_ftd_derived_views(config))
    rows = index.search("192.0.2.1")["categories"][0]["rows"]
    assert [row["name"] for row in rows] == ["host"]

    # Duplicate identifiers cannot be used for navigation.
    config.network_addresses.append(CiscoFTDNetworkAddress(**record("a", "duplicate"), value="192.0.2.2"))
    index = FTDSearchIndex(config, SimpleNamespace(resolved_references=()))
    assert index.search("host")["categories"][0]["rows"][0]["navigation"] is None


def test_search_does_not_expose_credentials_in_typed_text():
    address = CiscoFTDNetworkAddress(
        **record("a", "host"), value="192.0.2.1",
        description="password secret-value https://user:pass@example.org/?token=secret-token",
    )
    config = CiscoFTDConfig(network_addresses=[address])
    index = FTDSearchIndex(config, build_ftd_derived_views(config))
    row = index.search("host")["categories"][0]["rows"][0]
    assert "secret-value" not in str(row)
    assert "user:pass" not in str(row)
    assert "secret-token" not in str(row)


def test_unresolved_named_reference_is_labeled_and_does_not_propagate():
    group = CiscoFTDNetworkGroup(**record("g", "group"),
                                members=[CiscoFTDReference(name="missing-host")])
    outer = CiscoFTDNetworkGroup(**record("outer", "outer"), members=[ref("g")])
    config = CiscoFTDConfig(network_groups=[group, outer])
    index = FTDSearchIndex(config, build_ftd_derived_views(config))
    rows = index.search("missing-host")["categories"][0]["rows"]
    assert [(row["name"], row["match_reason"]) for row in rows] == [
        ("group", "Reference text (resolution unverified)")
    ]


def test_matching_url_is_displayed_even_after_first_four_entries():
    resource = CiscoFTDNativeResource(
        **record("url", "list"), source_attributes={"resource_type": "URLObject"},
        raw_extra={"entries": ["https://a.example", "https://b.example", "https://c.example",
                               "https://d.example", "https://*.target.example"]},
    )
    config = CiscoFTDConfig(native_resources=[resource])
    row = FTDSearchIndex(config, build_ftd_derived_views(config)).search(
        "target.example"
    )["categories"][0]["rows"][0]
    assert "https://*.target.example" in row["value"]
