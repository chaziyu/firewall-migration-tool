from fwmigrate.vendors.fortigate.extraction.coverage import (
    build_typed_source_identity_index, build_typed_source_inventory, find_typed_source_object,
)
from fwmigrate.vendors.fortigate.extraction.extractor import extract_fortigate_config
from fwmigrate.vendors.fortigate.parser import parse_fortigate_config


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
    extracted = extract_fortigate_config(parse_fortigate_config(source))
    index = build_typed_source_identity_index(build_typed_source_inventory(extracted.config))
    child = next(r for r in extracted.source_objects if r.source_path == "system dhcp server ip-range")
    assert child.identity.object_name == "007"
    assert child.identity.parent_objects == ("001",)
    assert find_typed_source_object(index, child) is not None
