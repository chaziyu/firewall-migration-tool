"""Structural ordering and identity contracts for the FortiGate index."""

from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.extraction.common import iter_grouped_section_edits
from fwmigrate.vendors.fortigate.parser import parse_fortigate_config


def test_index_preserves_inventory_order_and_scopes(fortigate_tree):
    tree = fortigate_tree("""config global
config system global
end
end
config vdom
edit tenant
config parent
edit p
config nested
end
next
config direct
edit d
next
end
end
next
end
config tail
end
""")
    index = SectionIndex.build(tree)
    assert [item.source_path for item in index.entries] == [
        "system global", "parent", "parent nested", "parent direct", "tail",
    ]
    assert index.entries[0].cli_scope == "global"
    assert index.entries[0].vdom is None
    assert index.entries[2].parent_objects == ("p",)
    assert index.entries[2].cli_path == ("vdom", "tenant", "parent", "p", "nested")
    assert index.entries[2].vdom == "tenant"


def test_full_paths_preserve_parent_scope_duplicates_and_empty_blocks():
    source = """config global
config system global
end
end
config vdom
edit blue
config system sdwan
config health-check
edit Google
config sla
edit 1
set latency-threshold 100
next
edit 1
next
end
next
edit Other
config sla
edit 1
next
end
next
end
end
next
edit red
config system sdwan
config health-check
edit Google
config sla
edit 1
next
end
next
end
end
next
end
config empty
end
"""
    with parse_fortigate_config(source) as tree:
        index = SectionIndex.build(tree)
        path = "system sdwan health-check sla"
        entries = index.get(path)
        assert [(e.cli_scope, e.vdom, e.parent_objects) for e in entries] == [
            ("vdom", "blue", ("Google",)),
            ("vdom", "blue", ("Other",)),
            ("vdom", "red", ("Google",)),
        ]
        assert entries[0].cli_path == (
            "vdom", "blue", "system sdwan", "health-check", "Google", "sla",
        )
        assert [e.parent_objects for e in index.iter_configs(path)] == [
            ("Google",), ("Other",), ("Google",),
        ]
        assert [e.edit.name for e in index.iter_edits(path)] == ["1", "1", "1", "1"]
        assert [len(edits) for _, edits in iter_grouped_section_edits(index, path)] == [2, 1, 1]
        assert index.get("sla") == ()
        assert index.get("system global")[0].cli_scope == "global"
        assert len(index.get("empty")) == 1
        assert list(index.iter_edits("empty")) == []
        assert all(any(e is item for item in index.entries) for e in entries)


def test_index_handles_deep_native_structure_without_recursion():
    depth = 1200
    with parse_fortigate_config("config x\n" * depth + "end\n" * depth) as tree:
        index = SectionIndex.build(tree)
        assert len(index.entries) == depth
        assert index.entries[-1].source_path.count(" ") == depth - 1
