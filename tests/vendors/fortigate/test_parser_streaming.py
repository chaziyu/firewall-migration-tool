import pytest

from fwmigrate.vendors.fortigate.parser import ParserError, parse_fortigate_config
from fwmigrate.vendors.fortigate.compact_ast import CompactFortiGateTree

pytestmark = pytest.mark.native


def test_native_parser_preserves_lexical_values_and_lines():
    source = (
        '# header\r\nconfig firewall address\r\nedit "中文 café"\r\n'
        'set member "" "a b" "#literal"\r\n'
        'set comment "escaped \\" quote"\r\n'
        'set description "first\r\nsecond"\r\n'
        'future-command raw\r\nnext\r\nend\r\n'
    )
    with parse_fortigate_config(source) as tree:
        assert isinstance(tree, CompactFortiGateTree)
        edit = tree.configs[0].edits[0]
        assert edit.name == "中文 café"
        assert [(c.values, c.line_number) for c in edit.commands[:3]] == [
            (["", "a b", "#literal"], 4),
            (['escaped " quote'], 5),
            (["first\nsecond"], 6),
        ]
        assert edit.commands[3].line_number == 8
        assert tree.comments[0].line_number == 1


@pytest.mark.parametrize("separator", ["\x0b", "\x0c"])
def test_control_separators_preserve_line_numbers(separator):
    with parse_fortigate_config(f"config system global\nset hostname edge{separator}set alias test\nend\n") as tree:
        assert [c.line_number for c in tree.configs[0].commands] == [2, 3]


def test_unterminated_config_raises():
    with pytest.raises(ParserError, match="Unterminated config"):
        parse_fortigate_config("config system global\n")


def test_missing_native_extension_fails_explicitly(monkeypatch):
    from fwmigrate.vendors.fortigate import parser

    def unavailable(name):
        raise ImportError(f"Required native extension is unavailable: {name}")

    monkeypatch.setattr(parser, "_fortigate_native", None)
    monkeypatch.setattr(parser, "load_extension", unavailable)
    with pytest.raises(ImportError, match="Required native extension"):
        parse_fortigate_config("config system global\nend\n")


def test_collection_redacts_multiline_secrets():
    from fwmigrate.vendors.fortigate.collection_source import FortiGateCollectedSourceSanitizer

    source = 'config system global\nset password "first\nsecond"\nset hostname edge\nend\n'
    result = FortiGateCollectedSourceSanitizer().sanitize(source)
    assert "first" not in result and "second" not in result
    assert 'set password "[REDACTED]"' in result
    assert "set hostname edge" in result


def test_streaming_bom_and_line_endings():
    with parse_fortigate_config(
        '\ufeff# header\rconfig system global\r\nset comment "first\rsecond"\n'
        'set member "" \'single\\slash\' "a\\\\b"\r\nend'
    ) as tree:
        assert tree.comments[0].line_number == 1
        commands = tree.configs[0].commands
        assert commands[0].values == ["first\nsecond"]
        assert commands[1].values == ["", "single\\slash", "a\\b"]
        assert commands[1].line_number == 5


def test_closing_commands_reject_extra_arguments():
    with pytest.raises(ParserError, match="Unexpected token"):
        parse_fortigate_config("config system global\nend extra\n")


def test_implicit_vdom_end():
    with parse_fortigate_config(
        "config vdom\nedit root\nconfig system global\nend\nend\n"
    ) as tree:
        assert tree.configs[0].edits[0].end_line_number == 5
