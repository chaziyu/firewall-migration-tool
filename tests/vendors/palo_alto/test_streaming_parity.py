from __future__ import annotations

from pathlib import Path

import pytest

from fwmigrate.vendors.palo_alto.source_builder import build_panos_config

FIXTURE_DIR = Path(__file__).resolve().parents[2] / "fixtures/palo_alto"
FIXTURES = (
    "integrated_panorama.xml",
    "integrated_firewall.xml",
    "template_scope.xml",
    "nat_pipeline_conformance.xml",
    "phase94_production.xml",
)


@pytest.mark.parametrize("filename", FIXTURES)
def test_palo_alto_streaming_matches_full_tree(filename: str) -> None:
    content = (FIXTURE_DIR / filename).read_text(encoding="utf-8")
    stream_cfg = build_panos_config(content, streaming=True)
    full_cfg = build_panos_config(content, streaming=False)

    assert stream_cfg.model_dump(mode="json") == full_cfg.model_dump(mode="json")


@pytest.mark.parametrize(
    ("bad_xml", "expected_substr"),
    [
        ("<!DOCTYPE foo><config/>", "DTD/entity"),
        ("<!ENTITY x 'y'><config/>", "DTD/entity"),
        ("   ", "Empty configuration"),
        ("set deviceconfig system hostname fw1", "CLI 'set' format is not supported"),
        ("<other/>", "expected root element '<config>'"),
        ("<response><result><notconfig/></result></response>", "missing response/result/config"),
        ("<config><unclosed></config>", "Malformed XML"),
    ],
)
def test_palo_alto_streaming_security_and_error_parity(bad_xml: str, expected_substr: str) -> None:
    with pytest.raises(ValueError, match=expected_substr):
        build_panos_config(bad_xml, streaming=True)
    with pytest.raises(ValueError, match=expected_substr):
        build_panos_config(bad_xml, streaming=False)
