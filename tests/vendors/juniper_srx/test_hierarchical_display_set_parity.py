from pathlib import Path

import pytest

pytestmark = pytest.mark.fallback

from fwmigrate.vendors.juniper_srx.source_analysis import extract_juniper_source


FIXTURES = Path(__file__).parents[2] / "fixtures" / "juniper_srx"


def _semantics(analysis):
    context = analysis.config.get_context()
    book = context.address_books["global"]
    policy = context.policies[0]
    rule_set = context.nat.source_rule_sets["internet"]
    route = next(item for item in context.routes if item.destination == "203.0.113.0/24")
    interface = next(iter(context.interfaces["ge-0/0/0"].units.values()))
    return {
        "address": book.addresses["web"].prefix,
        "address_set": tuple(item.name for item in book.address_sets["web-servers"].members),
        "application": (context.applications["web-app"].top_level.protocol,
                        tuple(context.applications["web-app"].top_level.destination_ports)),
        "policy": (policy.from_zone, policy.to_zone, tuple(policy.source_addresses),
                   tuple(policy.applications), policy.action),
        "nat": (rule_set.from_context.zones, rule_set.to_context.zones,
                rule_set.rules[0].match.source_addresses, rule_set.rules[0].action),
        "route": (route.destination, tuple(route.next_hops)),
        "interface": tuple(item.address for item in interface.addresses),
        "flow_evidence": tuple(item.source_path for item in analysis.inventory_items
                                if item.source_path == "security flow"),
    }


def test_hierarchical_and_display_set_fixtures_match_supported_semantics():
    display_set = extract_juniper_source((FIXTURES / "coverage_smoke.set").read_text(encoding="utf-8"))
    hierarchical = extract_juniper_source((FIXTURES / "coverage_smoke.conf").read_text(encoding="utf-8"))

    assert display_set.source_format == "junos_display_set"
    assert hierarchical.source_format == "junos_hierarchical"
    assert _semantics(display_set) == _semantics(hierarchical)
    assert not display_set.unsupported_items
    assert not hierarchical.unsupported_items
    assert all(item.resolution_status != "UNRESOLVED" for item in display_set.derived.dependencies)
    assert all(item.resolution_status != "UNRESOLVED" for item in hierarchical.derived.dependencies)
