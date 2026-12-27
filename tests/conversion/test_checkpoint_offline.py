"""Check Point offline planning scope, selection, and integrity regressions (unified ConversionEngine)."""

from __future__ import annotations

import importlib
import json
from types import SimpleNamespace

import pytest

from fwmigrate.application.contracts import AnalysisResult
from fwmigrate.conversion.builtin import register_builtin_conversion_pairs
from fwmigrate.conversion.cache import ConversionCache
from fwmigrate.conversion.checkpoint_source_scope import available_domains, resolve_source_scope
from fwmigrate.conversion.engine import ConversionEngine
from tests.conversion.checkpoint_to_fortigate.test_conversion import _analyze, _cp_bundle
from tests.support.web import complete_checkpoint_scope, cp_sample_bundle_text


@pytest.fixture(scope="module", autouse=True)
def _register():
    register_builtin_conversion_pairs()


@pytest.fixture(params=["checkpoint_to_fortigate", "checkpoint_to_palo_alto"])
def pair_id(request):
    return request.param


def _entry(bundle: dict, digest: str = "synthetic-cp") -> AnalysisResult:
    analysis = _analyze(bundle)
    return AnalysisResult(
        evidence_id=f"ev-{digest}",
        source_digest=digest,
        source_name="cp.json",
        source_vendor="checkpoint",
        analysis=analysis,
    )


def test_object_scopes_skip_traffic_and_match_full(pair_id, monkeypatch):
    entry = _entry(complete_checkpoint_scope(_cp_bundle()), "scope-skip")
    eng_full = ConversionEngine(cache=ConversionCache())
    full = eng_full.convert(entry, pair_id=pair_id, scope="full")
    full_items = {i["key"]: i for i in full.result["items"]}

    caps_mod = importlib.import_module(f"fwmigrate.conversion.{pair_id}.capabilities")

    def unexpected(*args, **kwargs):
        raise AssertionError("Traffic planning should be skipped for object scopes")

    monkeypatch.setattr(caps_mod, "_handle_traffic", unexpected)
    eng = ConversionEngine(cache=ConversionCache())
    for scope, families in (
        ("addresses", {"address", "address_group"}),
        ("services", {"service", "service_group"}),
        ("objects", {"address", "address_group", "service", "service_group"}),
    ):
        res = eng.convert(entry, pair_id=pair_id, scope=scope)
        items = res.result["items"]
        assert items and all(i["family"] in families for i in items)
        for item in items:
            assert item["key"] in full_items
            assert item["dependencies"] == full_items[item["key"]]["dependencies"]


def test_export_binds_exact_revision_and_skips_reconversion(pair_id):
    entry = _entry(complete_checkpoint_scope(_cp_bundle()), "export-check")
    eng = ConversionEngine(cache=ConversionCache())
    res = eng.convert(entry, pair_id=pair_id, scope="objects")
    ready = [i for i in res.result["items"] if i["status"] == "converted"]
    assert ready
    assert res.status.value == "ready"
    assert res.output.is_partial  # A scoped result remains a partial firewall configuration.

    exp = eng.export(res.conversion_id, expected_revision=res.revision, export_format="commands")
    assert exp.content
    with pytest.raises(Exception):
        eng.export(res.conversion_id, expected_revision=res.revision + 1, export_format="commands")
    with pytest.raises(Exception):
        eng.export(res.conversion_id, expected_revision=None, export_format="commands")


def test_domain_uid_alias_and_cross_domain_identity_safety(pair_id):
    options = importlib.import_module(f"fwmigrate.conversion.{pair_id}.options")
    models = importlib.import_module(f"fwmigrate.conversion.{pair_id}.models")
    finding = getattr(models, "CPFGFinding", None) or models.CPPANFinding
    option_type = getattr(options, "CPFGMigrationOptions", None) or options.CPPANMigrationOptions
    config = SimpleNamespace(
        domains=[SimpleNamespace(name="A", uid="domain-a"), SimpleNamespace(name="B", uid="domain-b")],
        hosts=[
            SimpleNamespace(name="host-a", uid="same", domain_uid="domain-a"),
            SimpleNamespace(name="host-b", uid="same", domain_uid="domain-b"),
        ],
    )
    assert available_domains(config) == ("A", "B")
    scoped, err = resolve_source_scope(config, option_type(), finding_type=finding, planning_scope="objects")
    assert scoped is None and err.code == "SOURCE_DOMAIN_REQUIRED"
    scoped, err = resolve_source_scope(config, option_type(source_domain="A"), finding_type=finding, planning_scope="objects")
    assert not err and [h.name for h in scoped.hosts] == ["host-a"]
    config.hosts.append(SimpleNamespace(name="duplicate", uid="same", domain="A"))
    scoped, err = resolve_source_scope(config, option_type(source_domain="A"), finding_type=finding, planning_scope="objects")
    assert scoped is None and err.code == "SOURCE_OBJECT_IDENTITY_AMBIGUOUS"


def test_full_output_is_deterministic_and_non_empty(pair_id):
    entry = _entry(complete_checkpoint_scope(_cp_bundle()), "synthetic-source")
    mappings = {
        "interface_mapping": {"eth0": "port1", "eth1": "port2"}
        if pair_id.endswith("fortigate")
        else {"eth0": "ethernet1/1", "eth1": "ethernet1/2"},
        "zone_mapping": {"eth0": "trust", "eth1": "untrust"},
    }
    s1 = ConversionEngine(cache=ConversionCache()).convert(entry, pair_id=pair_id, scope="full", options=mappings)
    s2 = ConversionEngine(cache=ConversionCache()).convert(entry, pair_id=pair_id, scope="full", options=mappings)
    assert len(s1.output.commands) > 0
    assert s1.output.command_text == s2.output.command_text
    assert s1.output.commands == s2.output.commands


def test_blocking_traffic_findings_require_explicit_object_scope(pair_id):
    entry = _entry(_cp_bundle(), "incomplete-scope")
    eng = ConversionEngine(cache=ConversionCache())
    full = eng.convert(entry, pair_id=pair_id, scope="full")
    assert full.output.commands == ()
    assert any(d["severity"] == "error" for d in full.result["diagnostics"])

    scoped = eng.convert(entry, pair_id=pair_id, scope="addresses")
    assert any(i["status"] == "converted" for i in scoped.result["items"])
    assert len(scoped.output.commands) > 0


def test_explicit_domain_uid_without_domain_catalog(pair_id):
    bundle = json.loads(cp_sample_bundle_text())
    bundle.update(domain="Corp", domain_uid="domain-1", selected_domain="Corp", selected_domain_uid="domain-1")
    for response in bundle["responses"]:
        response.update(domain="Corp", domain_uid="domain-1")
    entry = _entry(complete_checkpoint_scope(bundle), "domain-uid-only")
    res = ConversionEngine(cache=ConversionCache()).convert(entry, pair_id=pair_id, scope="objects")
    assert res.result["items"]
    assert not any(d["severity"] == "error" for d in res.result["diagnostics"])
