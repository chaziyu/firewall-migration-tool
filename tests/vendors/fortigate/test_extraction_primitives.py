"""Contracts for shared extraction primitives and their run-scoped cache."""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from fwmigrate.vendors.fortigate.extraction.evaluation import (
    evaluate_nodes,
    use_evaluation_cache,
)
from fwmigrate.vendors.fortigate.extraction.extractor import extract_fortigate_config
from fwmigrate.vendors.fortigate.extraction.primitives import assign_numeric_id
from fwmigrate.vendors.fortigate.parser import parse_fortigate_config


def test_evaluation_preserves_updates_unsets_and_malformed_values(fortigate_tree):
    tree = fortigate_tree(
        "config user group\nedit a\nset member one\nnext\n"
        "edit a\nappend member two\nunset comment\nnext\n"
        "edit x\nset startport invalid\nnext\nend\n"
    )
    *edits, invalid = tree.configs[0].edits
    result = evaluate_nodes("user group", edits)
    assert result.values["member"] == ["one", "two"]
    assert "comment" in result.unset_fields
    malformed = evaluate_nodes(
        "firewall ippool",
        (invalid,),
    )
    assert malformed.untyped_values["unparsed_startport"] == "invalid"


def test_numeric_identity_preserves_native_spelling_and_bad_values():
    for raw, expected in (("01", 1), ("1", 1), ("bad", None)):
        values = {"raw_extra": {}}
        assign_numeric_id(values, raw)
        assert values["id"] == expected
        assert values["source_key"] == raw
        assert values["raw_extra"] == ({"unparsed_id": raw} if expected is None else {})


def test_numbered_children_keep_order_and_malformed_identity():
    source = """config router route-map
 edit map
  config rule
   edit 01
    set action permit
   next
   edit bad
    set action deny
   next
   edit 1
    set action permit
   next
  end
 next
end
config system dhcp server
 edit 1
  config ip-range
   edit bad
    set start-ip 192.0.2.1
   next
  end
 next
end
"""
    config = extract_fortigate_config(parse_fortigate_config(source)).config
    rules = config.routing.route_maps[0].rules
    assert [(rule.source_key, rule.id) for rule in rules] == [
        ("01", 1), ("bad", None), ("1", 1),
    ]
    assert rules[1].raw_extra["unparsed_id"] == "bad"
    address_range = config.network.dhcp_servers[0].ip_ranges[0]
    assert address_range.source_key == "bad"
    assert address_range.id is None
    assert address_range.raw_extra["unparsed_id"] == "bad"


def test_cache_restores_nested_and_failed_runs(fortigate_tree):
    config = fortigate_tree("config firewall address\nset comment one\nedit a\nset comment one\nnext\nend\n").configs[0]
    edit = config.edits[0]
    with use_evaluation_cache({}):
        outer = evaluate_nodes("firewall address", (edit,))
        assert evaluate_nodes("firewall address", [edit]) is outer
        assert evaluate_nodes("firewall address", (config,)) is not outer
        with pytest.raises(RuntimeError):
            with use_evaluation_cache({}):
                assert evaluate_nodes("firewall address", (edit,)) is not outer
                raise RuntimeError("synthetic failure")
        assert evaluate_nodes("firewall address", (edit,)) is outer
    assert evaluate_nodes("firewall address", (edit,)) is not outer


def test_cache_uses_native_node_ids_and_kind(fortigate_tree):
    first, second = fortigate_tree("config x\nedit a\nnext\nedit a\nnext\nend\n").configs[0].edits
    cache = {}
    with use_evaluation_cache(cache):
        evaluate_nodes("firewall address", (first,))
        evaluate_nodes("firewall address", (first, second))
    assert ("firewall address", ((first.kind, first.node_id),)) in cache
    assert ("firewall address", ((first.kind, first.node_id), (second.kind, second.node_id))) in cache


def test_concurrent_runs_have_separate_caches(fortigate_tree):
    edit = fortigate_tree("config x\nedit a\nset comment one\nnext\nend\n").configs[0].edits[0]
    barrier = Barrier(2)

    def run():
        with use_evaluation_cache({}):
            result = evaluate_nodes("firewall address", (edit,))
            barrier.wait(timeout=10)
            assert evaluate_nodes("firewall address", (edit,)) is result
            return result

    with ThreadPoolExecutor(max_workers=2) as executor:
        first, second = list(executor.map(lambda _: run(), range(2)))
    assert first is not second


def test_scopes_tuple_settings_and_nested_context_are_preserved():
    source = """config vdom
 edit tenant
  config system global
   set hostname one
  end
  config system global
   set hostname two
  end
  config firewall address6
   edit net
    set ip6 2001:db8::/64
   next
  end
  config dlp sensor
   edit sensor
    config entries
     edit 1
      set filter-type dictionary
     next
    end
   next
  end
 next
end
"""
    config = extract_fortigate_config(parse_fortigate_config(source)).config
    assert isinstance(config.system.global_settings, tuple)
    assert [item.hostname for item in config.system.global_settings] == ["one", "two"]
    address = config.objects.addresses[0]
    assert address.address_family == "ipv6"
    assert address.source_scope.vdom == "tenant"
    sensor = config.security.dlp_dependencies[0]
    assert sensor.children[0].source_parents == ("sensor",)
    assert sensor.children[0].source_scope.vdom == "tenant"


def test_specialized_records_do_not_retain_credentials():
    source = """config system automation-trigger
 edit trigger
  set password canary-trigger
 next
end
config system automation-action
 edit action
  set script canary-script
  set password canary-action
 next
end
config dlp sensor
 edit sensor
  set password canary-dlp
 next
end
config vpn ipsec phase1-interface
 edit tunnel
  set psksecret canary-ipsec
 next
end
"""
    result = extract_fortigate_config(parse_fortigate_config(source))
    rendered = repr(result.config.model_dump()) + repr(result.source_objects)
    for secret in (
        "canary-trigger",
        "canary-script",
        "canary-action",
        "canary-dlp",
        "canary-ipsec",
    ):
        assert secret not in rendered
