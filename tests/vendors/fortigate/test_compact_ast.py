from __future__ import annotations

import os
from pathlib import Path

import pytest

from fwmigrate.vendors.fortigate.compact_ast import CompactFortiGateTree
from fwmigrate.vendors.fortigate.extraction.extractor import extract_fortigate_config
from tests.support.fortigate import extract_fortigate_source
from fwmigrate.vendors.fortigate.nodes import CommandNode, UnknownCommandNode
from fwmigrate.vendors.fortigate.parser import ParserError, parse_fortigate_config


FIXTURES = (
    Path(__file__).resolve().parents[2] / "fixtures/example_fortigate.conf",
    Path(__file__).resolve().parents[2] / "fixtures/fortigate/p0_edge_cases.conf",
)


@pytest.mark.native
@pytest.mark.parity
@pytest.mark.parametrize("fixture_path", FIXTURES)
def test_compact_ast_extraction_is_repeatable_and_releases(fixture_path: Path) -> None:
    if os.environ.get("FWMIGRATE_NATIVE_MODE") == "off":
        pytest.skip("Native compact AST extraction is covered by the required-native job")
    text = fixture_path.read_text(encoding="utf-8")

    with parse_fortigate_config(text) as compact_tree:
        assert isinstance(compact_tree, CompactFortiGateTree)
        assert compact_tree.memory_usage_bytes() > 0
        compact_result = extract_fortigate_config(compact_tree)
        assert compact_tree.memory_usage_bytes() > 0
    assert compact_tree.memory_usage_bytes() == 0

    second_result = extract_fortigate_source(text)

    assert compact_result.config == second_result.config
    assert compact_result.source_objects == second_result.source_objects
    assert compact_result.source_metadata == second_result.source_metadata


@pytest.mark.parametrize(
    ("bad_text", "exc_cls"),
    [
        ('config system global\n    set hostname "unterminated\nend\n', ParserError),
        ("config system global\n    edit \"x\"\n    next\n", ParserError),
        ("config system global\n    set\nend\n", ParserError),
    ],
)
def test_compact_ast_rejects_malformed_input(bad_text: str, exc_cls: type[Exception]) -> None:
    with pytest.raises(exc_cls) as exc:
        parse_fortigate_config(bad_text)
    assert str(exc.value)


def test_compact_ast_preserves_multiline_quoted_and_unknown_commands() -> None:
    text = (
        "#config-version=FG6H0E-7.2.9-FW-build1688-240813\n"
        "config system global\n"
        '    set hostname "fw-edge"\n'
        '    set banner "line1\n'
        'line2"\n'
        "    custom-unknown-cmd arg1 arg2\n"
        "end\n"
    )
    with parse_fortigate_config(text) as tree:
        assert tree.configs[0].commands == [
            CommandNode("set", "hostname", ["fw-edge"], 3),
            CommandNode("set", "banner", ["line1\nline2"], 4),
            UnknownCommandNode("custom-unknown-cmd", ["arg1", "arg2"], 6),
        ]
