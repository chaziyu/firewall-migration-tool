"""Thin runtime checks for the shared conversion engine."""

from dataclasses import replace
import json

import pytest
from click.testing import CliRunner

from fwmigrate.application.errors import ConflictError, ValidationError
from fwmigrate.conversion.builtin import register_builtin_conversion_pairs
from fwmigrate.conversion.cache import ConversionCache
from fwmigrate.conversion.engine import ConversionEngine
from fwmigrate.main import cli
from fwmigrate.source_reporting.builtin import register_builtin_source_reporters
from tests.support.conversion import FIXTURES, FG_VALID_MAPPINGS, SAMPLE_ASA, conversion_entry, cp_bundle
from tests.support.web import complete_checkpoint_scope


@pytest.fixture(autouse=True)
def _register():
    register_builtin_conversion_pairs()
    register_builtin_source_reporters()


def _fortigate_entry():
    path = FIXTURES / "fortigate" / "palo_alto_mvp.conf"
    return conversion_entry("fortigate", path.read_bytes(), path.name)


def test_conversion_engine_failure_recovery(monkeypatch):
    entry = _fortigate_entry()
    pair = "fortigate_to_palo_alto"
    engine = ConversionEngine(cache=ConversionCache())
    original = engine.convert(entry, pair_id=pair, scope="addresses", options=FG_VALID_MAPPINGS)
    assert original.output.commands
    provider = engine.registry.get_pair(pair).load_provider()
    capabilities = provider.capabilities()

    def fail(_context):
        raise RuntimeError("synthetic handler failure")

    with monkeypatch.context() as patch:
        patch.setattr(provider, "capabilities", lambda: tuple(
            replace(cap, handler=fail) if cap.family == "services" else cap
            for cap in capabilities
        ))
        with pytest.raises(RuntimeError, match="synthetic handler failure"):
            engine.update(original.conversion_id, expected_revision=original.revision,
                          entry=entry, scope="full")

    retained = engine.get_session(original.conversion_id)
    assert retained.revision == original.revision
    assert retained.output.command_text == original.output.command_text
    recovered = engine.update(original.conversion_id, expected_revision=original.revision,
                              entry=entry, scope="full")
    clean = ConversionEngine(cache=ConversionCache()).convert(
        entry, pair_id=pair, scope="full", options=FG_VALID_MAPPINGS,
    )
    assert recovered.revision == original.revision + 1
    assert recovered.output.commands
    assert recovered.output.command_text == clean.output.command_text


def test_conversion_cache_limits():
    cache = ConversionCache(max_sessions=2, max_unit_entries=2, max_bytes=1024, ttl_seconds=60)
    for key in ("u1", "u2", "u3"):
        cache.put_unit(key, "x" * 100)
    assert cache.unit_count() <= 2
    assert cache.get_unit("u1") is None
    assert cache.get_unit("u3") is not None
    assert cache.approx_bytes() <= 1024
    cache.clear_all()
    assert cache.unit_count() == cache.session_count() == 0

    tiny = ConversionCache(max_bytes=1)
    engine = ConversionEngine(cache=tiny)
    with pytest.raises(ValidationError, match="memory limit"):
        engine.convert(_fortigate_entry(), pair_id="fortigate_to_palo_alto", scope="addresses")
    assert tiny.session_count() == 0


@pytest.mark.parametrize(
    "pair,mappings,new_port",
    [
        ("cisco_asa_to_fortigate",
         {"interface_mapping": {"inside": "port1", "outside": "port2"}}, "port9"),
        ("cisco_asa_to_palo_alto",
         {"interface_mapping": {"inside": "ethernet1/1", "outside": "ethernet1/2"},
          "zone_mapping": {"inside": "trust", "outside": "untrust"}}, "ethernet1/9"),
    ],
)
def test_conversion_cache_invalidation(pair, mappings, new_port):
    entry = conversion_entry("cisco_asa", SAMPLE_ASA, "sample_asa.cfg")
    engine = ConversionEngine(cache=ConversionCache())
    first = engine.convert(entry, pair_id=pair, scope="full", options=mappings)
    assert first.output.commands
    updated = engine.update(first.conversion_id, expected_revision=first.revision,
                            entry=entry, options={"interface_mapping": {"inside": new_port}})
    assert updated.output.commands
    assert updated.output.command_text != first.output.command_text
    clean_options = {**mappings, "interface_mapping": {**mappings["interface_mapping"], "inside": new_port}}
    clean = ConversionEngine(cache=ConversionCache()).convert(
        entry, pair_id=pair, scope="full", options=clean_options,
    )
    assert updated.output.command_text == clean.output.command_text
    assert updated.status == clean.status
    with pytest.raises(ConflictError):
        engine.export(updated.conversion_id, expected_revision=first.revision, export_format="commands")
    assert engine.export(updated.conversion_id, expected_revision=updated.revision, export_format="commands").content


@pytest.mark.parametrize("target,fmt", [("fortigate", "conf"), ("palo_alto", "set")])
def test_conversion_cli_execution(tmp_path, target, fmt):
    source = tmp_path / "cp_export.json"
    output = tmp_path / "out"
    source.write_text(json.dumps(complete_checkpoint_scope(cp_bundle())), encoding="utf-8")
    result = CliRunner().invoke(cli, [
        "migrate", "--input", str(source), "--source-vendor", "checkpoint",
        "--target-vendor", target, "--format", fmt, "--output", str(output),
    ])
    assert result.exit_code == 0, result.output
    files = list(output.glob(f"*.{fmt}"))
    assert files and any(path.stat().st_size > 0 for path in files)
