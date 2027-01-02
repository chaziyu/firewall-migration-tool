from tests.support.fortigate import extract_fortigate_source
from fwmigrate.vendors.fortigate.extraction.coverage import (
    build_typed_source_identity_index,
    build_typed_source_inventory, find_typed_source_object,
)


def test_nested_raw_edit_key_and_parent_are_preserved():
    source = """config system dhcp server
 edit 001
  config ip-range
   edit 007
    set start-ip 192.0.2.1
   next
  end
 next
end
"""
    extracted = extract_fortigate_source(source)
    index = build_typed_source_identity_index(build_typed_source_inventory(extracted.config))
    child = next(r for r in extracted.source_objects if r.source_path == "system dhcp server ip-range")
    assert child.identity.object_name == "007"
    assert child.identity.parent_objects == ("001",)
    assert find_typed_source_object(index, child) is not None


def test_all_typed_source_indexes_share_one_registry_traversal(monkeypatch):
    extracted = extract_fortigate_source(
        "config firewall address\n edit web\n"
        "  set subnet 192.0.2.10 255.255.255.255\n next\nend"
    )
    from fwmigrate.vendors.fortigate.extraction import coverage

    original = coverage.iter_typed_source_objects
    visits = 0

    def counted(*args, **kwargs):
        nonlocal visits
        for item in original(*args, **kwargs):
            visits += 1
            yield item

    monkeypatch.setattr(coverage, "iter_typed_source_objects", counted)
    inventory, identity_index, model_identity_index = coverage.build_source_indexes(extracted.config)

    assert visits == sum(len(items) for items in inventory.values())
    assert identity_index == build_typed_source_identity_index(inventory)
    assert len(model_identity_index) == sum(len(items) for items in inventory.values())
