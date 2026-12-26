"""Check Point offline planning scope, selection, and integrity regressions."""
import importlib
from types import SimpleNamespace

import pytest

from fwmigrate.conversion.checkpoint_source_scope import available_domains, resolve_source_scope
from tests.conversion.checkpoint_to_fortigate.test_conversion import _analyze, _cp_bundle
from tests.support.web import complete_checkpoint_scope


@pytest.fixture(params=["checkpoint_to_fortigate", "checkpoint_to_palo_alto"])
def pair(request):
    name = request.param
    package = "fwmigrate.conversion." + name
    return (name, importlib.import_module(package + ".application"),
            importlib.import_module(package + ".planner"),
            importlib.import_module(package + ".options"))


def test_object_scopes_skip_traffic_and_match_full(pair, monkeypatch):
    _, app, planner, _ = pair
    analysis = _analyze(complete_checkpoint_scope(_cp_bundle()))
    full = app.prepare_design(analysis, {}, "source")["draft"]
    full_rows = {row["key"]: row for row in full["configuration"]}

    def unexpected(*args, **kwargs):
        raise AssertionError("Traffic planning should be skipped")

    for name in ("plan_topology", "plan_policies", "plan_nat", "flatten_ordered_layers"):
        monkeypatch.setattr(planner, name, unexpected)
    monkeypatch.setattr("fwmigrate.conversion.checkpoint_source_scope.build_scoped_view", unexpected)
    for scope, families in (("addresses", {"address", "address_group"}),
                            ("services", {"service", "service_group"}),
                            ("objects", {"address", "address_group", "service", "service_group"})):
        prepared = app.prepare_design(analysis, {}, "source", planning_scope=scope)
        rows = prepared["draft"]["configuration"]
        assert rows and all(row["family"] in families for row in rows)
        for row in rows:
            assert row["key"] in full_rows
            assert row["settings"] == full_rows[row["key"]]["settings"]
            assert row["dependencies"] == full_rows[row["key"]]["dependencies"]
        assert all(row["key"] not in {"policy_package", "access_layer"} for row in prepared["draft"]["decisions"])


def test_prepare_does_not_render_and_generate_checks_dependencies(pair, monkeypatch):
    _, app, planner, _ = pair
    analysis = _analyze(complete_checkpoint_scope(_cp_bundle()))
    workflow = importlib.import_module(app.__name__ + ".workflow")
    renderer = workflow.FGCLIRenderer if hasattr(workflow, "FGCLIRenderer") else workflow.PANSetRenderer
    calls = []
    original = next(value for value in vars(planner).values()
                    if isinstance(value, type) and value.__name__.startswith("CheckPointTo"))
    original_plan = original.plan

    def counted(self, *args, **kwargs):
        calls.append(1)
        return original_plan(self, *args, **kwargs)

    def no_render(*args, **kwargs):
        raise AssertionError("Preparation must not render commands")

    monkeypatch.setattr(original, "plan", counted)
    render = renderer.render
    monkeypatch.setattr(renderer, "render", no_render)
    prepared = app.prepare_design(analysis, {}, "source", planning_scope="objects")
    assert calls == [1]
    monkeypatch.setattr(renderer, "render", render)
    draft = prepared["draft"]
    ready = [r for r in draft["configuration"] if r["render_disposition"] in {"CREATE", "CONFIGURE", "REUSE"}]
    keys = [r["key"] for r in ready]
    assert keys
    artifact = app.generate_design(prepared, "source", draft["digest"], keys)
    assert calls == [1]
    assert artifact["report"]["plan_status"] == "PARTIAL"
    app.verify_export_artifact(artifact)
    for source, digest, selection in (("other", draft["digest"], keys), ("source", "stale", keys),
                                     ("source", draft["digest"], [keys[0], keys[0]]),
                                     ("source", draft["digest"], ["unknown"])):
        with pytest.raises(ValueError):
            app.generate_design(prepared, source, digest, selection)
    dependent = next((r for r in ready if r["dependencies"]), None)
    assert dependent is not None
    with pytest.raises(ValueError):
        app.generate_design(prepared, "source", draft["digest"], [dependent["key"]])
    artifact["report"]["source_digest"] = "other"
    with pytest.raises(ValueError):
        app.verify_export_artifact(artifact)


def test_domain_uid_alias_and_cross_domain_identity_safety(pair):
    _, _, _, options = pair
    finding = importlib.import_module(options.__package__ + ".models")
    finding = getattr(finding, "CPFGFinding", None) or finding.CPPANFinding
    option_type = getattr(options, "CPFGMigrationOptions", None) or options.CPPANMigrationOptions
    config = SimpleNamespace(
        domains=[SimpleNamespace(name="A", uid="domain-a"), SimpleNamespace(name="B", uid="domain-b")],
        hosts=[SimpleNamespace(name="host-a", uid="same", domain_uid="domain-a"),
               SimpleNamespace(name="host-b", uid="same", domain_uid="domain-b")],
    )
    assert available_domains(config) == ("A", "B")
    scoped, err = resolve_source_scope(config, option_type(), finding_type=finding, planning_scope="objects")
    assert scoped is None and err.code == "SOURCE_DOMAIN_REQUIRED"
    scoped, err = resolve_source_scope(config, option_type(source_domain="A"), finding_type=finding, planning_scope="objects")
    assert not err and [h.name for h in scoped.hosts] == ["host-a"]
    config.hosts.append(SimpleNamespace(name="duplicate", uid="same", domain="A"))
    scoped, err = resolve_source_scope(config, option_type(source_domain="A"), finding_type=finding, planning_scope="objects")
    assert scoped is None and err.code == "SOURCE_OBJECT_IDENTITY_AMBIGUOUS"


def test_full_output_matches_previous_synthetic_commands(pair):
    name, app, _, _ = pair
    analysis = _analyze(complete_checkpoint_scope(_cp_bundle()))
    options = {"interface_mapping": {"eth0": "port1", "eth1": "port2"} if name.endswith("fortigate")
               else {"eth0": "ethernet1/1", "eth1": "ethernet1/2"},
               "zone_mapping": {"eth0": "trust", "eth1": "untrust"}}
    prepared = app.prepare_design(analysis, options, "synthetic-source")
    draft = prepared["draft"]
    keys = [r["key"] for r in draft["configuration"] if r["render_disposition"] in {"CREATE", "CONFIGURE", "REUSE"}]
    artifact = app.generate_design(prepared, "synthetic-source", draft["digest"], keys)
    expected = ("b8c62c561adf18bfbf9f1de3ce094dbb6870b6cddc6c3c6d7ad30edb48e15579"
                if name.endswith("fortigate") else "26a9b848771a6c043eea997ecb8f52d44203fce0771873adc257c8e5a4485eb9")
    assert artifact["command_sha256"] == expected

def test_blocking_traffic_findings_require_explicit_object_scope(pair):
    _, app, _, _ = pair
    analysis = _analyze(_cp_bundle())
    prepared = app.prepare_design(analysis, {}, "source")
    draft = prepared["draft"]
    assert any(row["blocking"] for row in draft["findings"])
    assert all(row["render_disposition"] == "BLOCK" for row in draft["configuration"])
    with pytest.raises(ValueError):
        app.generate_design(prepared, "source", draft["digest"], [draft["configuration"][0]["key"]])
    scoped = app.prepare_design(analysis, {}, "source", planning_scope="addresses")
    assert any(row["render_disposition"] == "CREATE" for row in scoped["draft"]["configuration"])


def test_explicit_domain_uid_without_domain_catalog(pair):
    import json
    from tests.support.web import cp_sample_bundle_text

    _, app, _, _ = pair
    bundle = json.loads(cp_sample_bundle_text())
    bundle.update(domain="Corp", domain_uid="domain-1", selected_domain="Corp", selected_domain_uid="domain-1")
    for response in bundle["responses"]:
        response.update(domain="Corp", domain_uid="domain-1")
    analysis = _analyze(complete_checkpoint_scope(bundle))
    prepared = app.prepare_design(analysis, {}, "source", planning_scope="objects")
    assert prepared["draft"]["options"]["source_domain"] == "Corp"
    assert prepared["draft"]["configuration"]
    assert not any(row["blocking"] for row in prepared["draft"]["findings"])
