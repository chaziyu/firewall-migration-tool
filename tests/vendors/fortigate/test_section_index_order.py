"""The extraction and evidence traversals intentionally have different order."""

from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.nodes import ConfigNode, EditNode, FortiGateConfigTree


def test_index_preserves_both_orders_and_scopes():
    root = ConfigNode(
        "parent",
        children=[ConfigNode("direct", edits=[EditNode("d")])],
        edits=[EditNode("p", children=[ConfigNode("nested")])],
    )
    tree = FortiGateConfigTree(configs=[
        ConfigNode("global", children=[ConfigNode("system global")]),
        ConfigNode("vdom", edits=[EditNode("tenant", children=[root])]),
        ConfigNode("tail"),
    ])
    index = SectionIndex.build(tree)
    assert [item.source_path for item in index.entries] == [
        "system global", "parent", "parent direct", "parent nested", "tail",
    ]
    assert [item.source_path for item in index.source_entries] == [
        "system global", "parent", "parent nested", "parent direct", "tail",
    ]
    assert index.entries[0].cli_scope == "global"
    assert index.entries[0].vdom is None
    assert index.entries[3].parent_objects == ("p",)
    assert index.entries[3].cli_path == ("vdom", "tenant", "parent", "p", "nested")
    assert index.entries[3].vdom == "tenant"
