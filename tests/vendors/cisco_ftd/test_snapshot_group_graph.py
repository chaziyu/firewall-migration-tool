import xml.etree.ElementTree as ET

from fwmigrate.vendors.cisco_ftd.derived import build_ftd_derived_views
from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import map_deployment
from fwmigrate.vendors.cisco_ftd.fmc.backup.snapshot.objects import add_snapshot_objects
from fwmigrate.vendors.cisco_ftd.snapshot_reporting import (
    snapshot_group_bindings, snapshot_object_count, snapshot_object_rows,
)


def test_nested_groups_report_cycles_and_partial_descendants_without_mutating_source():
    root = ET.fromstring("""<root>
      <vms-object id="1" group="true"><type>Network</type><refs>2</refs></vms-object>
      <vms-object id="2" group="true"><type>Network</type><refs>3</refs></vms-object>
      <vms-object id="3" group="true"><type>Network</type><refs>2</refs></vms-object>
      <vms-object id="4" group="true"><type>Network</type><refs>5</refs></vms-object>
      <vms-object id="5" group="true"><type>Network</type><refs>99</refs></vms-object>
      <vms-object id="6" group="true"><type>Network</type><refs>7</refs></vms-object>
      <vms-object id="7" group="false"><type>Network</type><data><networks>
        <format>ipv4</format><address>192.0.2.1</address><mask>32</mask>
      </networks></data></vms-object>
      <vms-object id="8" group="true"><type>Network</type><refs>8</refs></vms-object>
    </root>""")
    config = map_deployment([], "1", "2")
    add_snapshot_objects(config, root)
    before = config.model_dump_json()
    graph = build_ftd_derived_views(config).snapshot_group_graph
    def status(number):
        return graph.groups[f"vms-object:Network:{number}"]["status"]
    assert [status(n) for n in range(1, 7)] == [
        "REACHES_CYCLE", "CYCLE", "CYCLE", "PARTIAL", "PARTIAL", "OBSERVED_LINKS_RESOLVED"]
    assert status(8) == "CYCLE"
    rows = list(snapshot_object_rows(config, graph))
    assert len(rows) == snapshot_object_count(config)
    assert sum(row["status"] == "CYCLE" for row in rows) == 3
    bindings = snapshot_group_bindings({"native_bindings": {"condition/sources": {"entries": [
        {"inventory_id": "vms-object:Network:1"}, {"inventory_id": "vms-object:Network:4"},
        {"inventory_id": "vms-object:Network:7"},
    ]}}}, graph)
    assert [(row["position"], row["status"]) for row in bindings] == [(1, "REACHES_CYCLE"), (2, "PARTIAL")]
    assert config.model_dump_json() == before


def test_deep_group_chain_does_not_recurse():
    root = ET.Element("root")
    for n in range(1, 1501):
        obj = ET.SubElement(root, "vms-object", id=str(n), group="true")
        ET.SubElement(obj, "type").text = "Network"
        ET.SubElement(obj, "refs").text = str(n + 1)
    config = map_deployment([], "1", "2")
    add_snapshot_objects(config, root)
    graph = build_ftd_derived_views(config).snapshot_group_graph
    assert graph.groups["vms-object:Network:1"]["status"] == "PARTIAL"
