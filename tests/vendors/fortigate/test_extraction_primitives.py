"""Contracts for shared extraction primitives and their run-scoped cache."""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from fwmigrate.vendors.fortigate.extraction.evaluation import (
    CommandEvaluationCache,
    evaluate_config,
    evaluate_edit,
    evaluate_edit_sequence,
    use_evaluation_cache,
)
from fwmigrate.vendors.fortigate.extraction.extractor import extract_fortigate_config
from fwmigrate.vendors.fortigate.extraction.primitives import assign_numeric_id
from fwmigrate.vendors.fortigate.nodes import CommandNode, ConfigNode, EditNode
from fwmigrate.vendors.fortigate.parser import parse_fortigate_config


def test_evaluation_preserves_updates_unsets_and_malformed_values():
    edits = [
        EditNode("a", commands=[CommandNode("set", "member", ["one"])]),
        EditNode(
            "a",
            commands=[
                CommandNode("append", "member", ["two"]),
                CommandNode("unset", "comment"),
            ],
        ),
    ]
    result = evaluate_edit_sequence("user group", edits)
    assert result.values["member"] == ["one", "two"]
    assert "comment" in result.unset_fields
    malformed = evaluate_edit(
        "firewall ippool",
        EditNode("x", commands=[CommandNode("set", "startport", ["invalid"])]),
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


def test_cache_restores_nested_and_failed_runs():
    edit = EditNode("a", commands=[CommandNode("set", "comment", ["one"])])
    config = ConfigNode("firewall address", commands=edit.commands)
    with use_evaluation_cache(CommandEvaluationCache()):
        outer = evaluate_edit("firewall address", edit)
        assert evaluate_edit_sequence("firewall address", [edit]) is outer
        assert evaluate_config("firewall address", config) is not outer
        with pytest.raises(RuntimeError):
            with use_evaluation_cache(CommandEvaluationCache()):
                assert evaluate_edit("firewall address", edit) is not outer
                raise RuntimeError("synthetic failure")
        assert evaluate_edit("firewall address", edit) is outer
    assert evaluate_edit("firewall address", edit) is not outer


def test_cache_retains_identity_owners_for_temporary_nodes():
    first, second = EditNode("a"), EditNode("a")
    cache = CommandEvaluationCache()
    with use_evaluation_cache(cache):
        evaluate_edit("firewall address", first)
        evaluate_edit_sequence("firewall address", (first, second))
    assert cache._owners[id(first)] is first
    assert cache._owners[id(second)] is second


def test_concurrent_runs_have_separate_caches():
    edit = EditNode("a", commands=[CommandNode("set", "comment", ["one"])])
    barrier = Barrier(2)

    def run():
        with use_evaluation_cache(CommandEvaluationCache()):
            result = evaluate_edit("firewall address", edit)
            barrier.wait(timeout=10)
            assert evaluate_edit("firewall address", edit) is result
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
