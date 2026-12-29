from fwmigrate.vendors.cisco_ftd.derived import build_ftd_derived_views
from fwmigrate.vendors.cisco_ftd.fmc.backup.lina_identity import add_lina_identity
from fwmigrate.vendors.cisco_ftd.fmc.backup.lina_pools import add_lina_pools
from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import map_deployment


def test_local_pools_resolve_only_in_selected_member():
    config = map_deployment([], "1", "2")
    text = """ip local pool V4 192.0.2.10-192.0.2.20 mask 255.255.255.0
ipv6 local pool V6 2001:db8::10/64 8
ip local pool BAD 192.0.2.20-192.0.2.10
group-policy STAFF internal
group-policy STAFF attributes
 address-pools value V4 V6
"""
    assert add_lina_pools(config, text, "member") == {"candidates": 3, "projected": 2, "unsupported": 1}
    add_lina_identity(config, text, "member")
    derived = build_ftd_derived_views(config)
    assert {e["target_name"] for e in derived.resolved_references if e["field"] == "address_pools"} == {"V4", "V6"}
    assert config.address_pools[1].source_representation == {"prefix_length": 64, "address_count": 8}
    assert not any(issue.field == "address_pools" for issue in derived.unresolved_references)


def test_duplicate_pool_names_are_ambiguous():
    config = map_deployment([], "1", "2")
    text = """ip local pool V4 192.0.2.10-192.0.2.20
ip local pool V4 192.0.2.30-192.0.2.40
group-policy STAFF attributes
 address-pools value V4
"""
    add_lina_pools(config, text, "member")
    add_lina_identity(config, text, "member")
    derived = build_ftd_derived_views(config)
    assert any(issue.field == "address_pools" and issue.status == "AMBIGUOUS"
               for issue in derived.unresolved_references)
