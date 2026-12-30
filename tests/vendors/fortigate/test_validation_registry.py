from unittest.mock import Mock

import pytest

from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter
from fwmigrate.vendors.fortigate.validation import context, registry
from fwmigrate.vendors.fortigate.validation.validator import validate_config
from scripts.benchmarks.fortigate_validation_snapshot import EDGE_SOURCE


def test_registry_runs_each_rule_once_without_rebuilding(monkeypatch):
    analysis = FortiGateSourceReporter().analyze_source(EDGE_SOURCE)
    rebuild = Mock(side_effect=AssertionError('unexpected rebuild'))
    monkeypatch.setattr(context, 'build_derived_views', rebuild)
    calls = []
    def wrap(rule):
        def run(*args):
            calls.append(rule.name)
            rule.run(*args)
        return registry.RuleSpec(rule.name, run)
    monkeypatch.setattr(registry, 'RULES', tuple(wrap(rule) for rule in registry.RULES))
    result = validate_config(analysis.extracted.config, derived=analysis.derived)
    assert result.issues == analysis.validation.issues
    assert calls == [rule.name for rule in registry.RULES]
    rebuild.assert_not_called()


def test_standalone_builds_once_and_rejects_foreign_derived(monkeypatch):
    analysis = FortiGateSourceReporter().analyze_source(EDGE_SOURCE)
    original = context.build_derived_views
    build = Mock(wraps=original)
    monkeypatch.setattr(context, 'build_derived_views', build)
    config = analysis.extracted.config
    assert validate_config(config).issues == analysis.validation.issues
    build.assert_called_once()
    with pytest.raises(ValueError, match='different FortiGate'):
        validate_config(config.model_copy(deep=True), derived=analysis.derived)
