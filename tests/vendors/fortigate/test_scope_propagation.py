from fwmigrate.vendors.fortigate.extraction.coverage import (
    build_typed_source_identity_index, build_typed_source_inventory, find_typed_source_object,
)
from fwmigrate.vendors.fortigate.extraction.extractor import extract_fortigate_config
from fwmigrate.vendors.fortigate.parser import parse_fortigate_config


SOURCE = """config global
 config system interface
  edit port1
   set vdom red
  next
  edit unassigned
   set type physical
  next
 end
 config firewall address
  edit shared-name
   set subnet 192.0.2.1 255.255.255.255
  next
 end
end
config vdom
 edit root
  config firewall address
   edit shared-name
    set subnet 192.0.2.2 255.255.255.255
   next
  end
 next
 edit red
  config firewall address
   edit shared-name
    set subnet 192.0.2.3 255.255.255.255
   next
  end
 next
 edit blue
  config firewall address6
   edit shared-name
    set ip6 2001:db8::1/128
   next
  end
 next
end
"""


def test_scope_propagation_and_exact_coverage():
    extracted = extract_fortigate_config(parse_fortigate_config(SOURCE))
    port, unassigned = extracted.config.network.interfaces
    assert port.source_scope.kind == "global" and port.vdom == "red"
    assert unassigned.source_scope.kind == "global" and unassigned.vdom is None
    index = build_typed_source_identity_index(build_typed_source_inventory(extracted.config))
    records = [r for r in extracted.source_objects if r.source_path.startswith("firewall address")]
    assert len(records) == 4
    assert len({r.identity for r in records}) == 4
    assert all(find_typed_source_object(index, r) is not None for r in records)
