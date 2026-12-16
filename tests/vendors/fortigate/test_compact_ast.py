from __future__ import annotations

import os
from pathlib import Path

import pytest

from fwmigrate.vendors.fortigate.compact_ast import CompactFortiGateTree
from fwmigrate.vendors.fortigate.extraction.extractor import extract_fortigate_config
from fwmigrate.vendors.fortigate.parser import ParserError, parse_fortigate_config


FIXTURES = (
    Path(__file__).resolve().parents[2] / "fixtures/example_fortigate.conf",
    Path(__file__).resolve().parents[2] / "fixtures/fortigate/p0_edge_cases.conf",
)


@pytest.mark.native
@pytest.mark.parity
@pytest.mark.parametrize("fixture_path", FIXTURES)
def test_compact_ast_extraction_parity_and_release(fixture_path: Path) -> None:
    if os.environ.get("FWMIGRATE_NATIVE_MODE") == "off":
        pytest.skip("Native compact AST extraction is covered by the required-native job")
    text = fixture_path.read_text(encoding="utf-8")

    compact_tree = parse_fortigate_config(text, compact=True)
    assert isinstance(compact_tree, CompactFortiGateTree)
    assert compact_tree.memory_usage_bytes() > 0

    compact_result = extract_fortigate_config(compact_tree)
    assert compact_tree.memory_usage_bytes() == 0

    py_tree = parse_fortigate_config(text, compact=False)
    py_result = extract_fortigate_config(py_tree)

    assert compact_result.config == py_result.config
    assert compact_result.source_objects == py_result.source_objects
    assert compact_result.source_metadata == py_result.source_metadata


@pytest.mark.parametrize(
    ("bad_text", "exc_cls"),
    [
        ('config system global\n    set hostname "unterminated\nend\n', ParserError),
        ("config system global\n    edit \"x\"\n    next\n", ParserError),
        ("config system global\n    set\nend\n", ParserError),
    ],
)
def test_compact_ast_malformed_diagnostics_parity(bad_text: str, exc_cls: type[Exception]) -> None:
    with pytest.raises(exc_cls) as compact_exc:
        parse_fortigate_config(bad_text, compact=True)
    with pytest.raises(exc_cls) as full_exc:
        parse_fortigate_config(bad_text, compact=False)

    assert str(compact_exc.value) == str(full_exc.value)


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
    compact_tree = parse_fortigate_config(text, compact=True)
    compact_res = extract_fortigate_config(compact_tree)
    full_res = extract_fortigate_config(parse_fortigate_config(text, compact=False))

    assert compact_res.config == full_res.config
    assert compact_res.source_objects == full_res.source_objects
    assert compact_res.source_metadata == full_res.source_metadata
