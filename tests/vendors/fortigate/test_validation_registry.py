from unittest.mock import Mock
from functools import wraps

import pytest

from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter
from fwmigrate.vendors.fortigate.validation import registry
from fwmigrate.vendors.fortigate.validation.validator import validate_config
from scripts.benchmarks.fortigate_validation_snapshot import EDGE_SOURCE


def test_registry_runs_each_rule_once_without_rebuilding(monkeypatch):
    analysis = FortiGateSourceReporter().analyze_source(EDGE_SOURCE)
    rebuild = Mock(side_effect=AssertionError('unexpected rebuild'))
    monkeypatch.setattr('fwmigrate.vendors.fortigate.derived.build_derived_views', rebuild)
    calls = []
    def wrap(rule):
        @wraps(rule)
        def run(*args):
            calls.append(rule.__name__)
            yield from rule(*args)
        return run
    monkeypatch.setattr(registry, 'RULES', tuple(wrap(rule) for rule in registry.RULES))
    result = validate_config(
        analysis.extracted.config,
        derived=analysis.derived,
        extracted=analysis.extracted,
    )
    assert result.issues == analysis.validation.issues
    assert calls == [rule.__name__ for rule in registry.RULES]
    rebuild.assert_not_called()


def test_validation_requires_matching_prepared_views():
    analysis = FortiGateSourceReporter().analyze_source(EDGE_SOURCE)
    config = analysis.extracted.config
    with pytest.raises(TypeError, match="derived"):
        validate_config(config)
    with pytest.raises(ValueError, match="different FortiGate"):
        validate_config(config.model_copy(deep=True), derived=analysis.derived)
