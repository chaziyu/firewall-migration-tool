import pytest

from fwmigrate.vendors.fortigate import _fortigate_native as native
from fwmigrate.vendors.fortigate.nodes import CommandNode, CommentNode, UnknownCommandNode
from fwmigrate.vendors.fortigate.parser import ParserError, parse_fortigate_config
from fwmigrate.vendors.fortigate.tokenizer import TokenizerError

pytestmark = pytest.mark.native


def test_evidence_and_materialized_snapshots_survive_release():
    source = (
        '# root\nfuture-root "a b"\nconfig x\n# config note\n'
        'edit "中文"\n# edit note\nfuture-edit ""\nset comment "a\\"b"\n'
        'config nested\n# nested note\nend\nnext\nend\n'
    )
    tree = parse_fortigate_config(source, compact=True)
    config = tree.configs[0]
    edit = config.edits[0]
    assert [c.value for c in tree.comments] == ["# root"]
    assert tree.unknown_commands == [UnknownCommandNode("future-root", ["a b"], 2)]
    assert [c.value for c in config.comments] == ["# config note"]
    assert [c.value for c in edit.comments] == ["# edit note"]
    assert [c.value for c in edit.children[0].comments] == ["# nested note"]
    commands = edit.commands
    assert commands == [UnknownCommandNode("future-edit", [""], 7), CommandNode("set", "comment", ['a"b'], 8)]
    snapshot = tree.materialize()
    tree.release()
    tree.release()
    assert tree.memory_usage_bytes() == 0
    assert commands[1].values == ['a"b']
    assert snapshot.configs[0].edits[0].commands == commands
    for read in (lambda: tree.configs, lambda: tree.unknown_commands, lambda: config.name,
                 lambda: config.edits, lambda: edit.commands, lambda: edit.comments):
        with pytest.raises(RuntimeError, match="Compact AST has been released"):
            read()


def test_native_release_guards_all_read_entry_points():
    cap = native.parse_fortigate_compact("config x\nset a b\nend\n", TokenizerError, ParserError)
    native.compact_release(cap)
    native.compact_release(cap)
    assert native.compact_memory_usage_bytes(cap) == 0
    reads = (
        lambda: native.compact_get_top_info(cap),
        lambda: native.compact_get_config_info(cap, 0),
        lambda: native.compact_get_edit_info(cap, 0),
        lambda: native.compact_get_commands(cap, False, 0, CommandNode, UnknownCommandNode),
        lambda: native.compact_get_comments(cap, False, 0, CommentNode),
        lambda: native.compact_get_unknown_commands(cap, UnknownCommandNode),
    )
    for read in reads:
        with pytest.raises(RuntimeError, match="Compact AST has been released"):
            read()


def test_release_during_native_materialization_is_rejected():
    cap = native.parse_fortigate_compact("config x\nset a b\nend\n", TokenizerError, ParserError)

    def command(*args):
        with pytest.raises(RuntimeError, match="being read"):
            native.compact_release(cap)
        return CommandNode(*args)

    assert native.compact_get_commands(cap, False, 0, command, UnknownCommandNode)[0].key == "a"
    native.compact_release(cap)


def test_deep_structure_uses_iterative_parser_and_materializer():
    depth = 3000
    source = "config x\n" * depth + "end\n" * depth
    tree = parse_fortigate_config(source)
    node = tree.configs[0]
    for _ in range(depth - 1):
        node = node.children[0]
    assert node.start_line_number == depth
    assert node.end_line_number == depth + 1


def test_unfinished_command_preserves_full_unknown_evidence():
    tree = parse_fortigate_config('future "unfinished\n')
    assert tree.unknown_commands == [UnknownCommandNode('future "unfinished', [], 1)]
