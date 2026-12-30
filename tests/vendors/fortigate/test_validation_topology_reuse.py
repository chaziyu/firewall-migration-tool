from dataclasses import replace
from unittest.mock import Mock

from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter
from fwmigrate.vendors.fortigate.validation.rules import network
from fwmigrate.vendors.fortigate.validation.validator import validate_config
from scripts.benchmarks.fortigate_validation_snapshot import EDGE_SOURCE


def test_fortilink_reuses_scoped_topology_index(monkeypatch):
    analysis = FortiGateSourceReporter().analyze_source(EDGE_SOURCE)
    build = Mock(side_effect=AssertionError('unexpected topology rebuild'))
    monkeypatch.setattr(network, 'build_topology_context', build)
    result = validate_config(analysis.extracted.config, derived=analysis.derived)
    assert result.issues == analysis.validation.issues
    build.assert_not_called()


def test_legacy_derived_without_topology_context_builds_once(monkeypatch):
    analysis = FortiGateSourceReporter().analyze_source(EDGE_SOURCE)
    build = Mock(wraps=network.build_topology_context)
    monkeypatch.setattr(network, 'build_topology_context', build)
    result = validate_config(analysis.extracted.config, derived=replace(analysis.derived, topology_context=None))
    assert result.issues == analysis.validation.issues
    build.assert_called_once_with(analysis.extracted.config)
