from dataclasses import replace
from unittest.mock import Mock

import pytest

from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter
from fwmigrate.vendors.fortigate.validation.validator import validate_config
from scripts.benchmarks.fortigate_validation_snapshot import EDGE_SOURCE


def test_fortilink_reuses_scoped_topology_index(monkeypatch):
    analysis = FortiGateSourceReporter().analyze_source(EDGE_SOURCE)
    build = Mock(side_effect=AssertionError('unexpected topology rebuild'))
    monkeypatch.setattr('fwmigrate.vendors.fortigate.relationships.topology.context.build_topology_context', build)
    result = validate_config(analysis.extracted.config, derived=analysis.derived)
    assert result.issues == analysis.validation.issues
    build.assert_not_called()


def test_missing_topology_context_is_rejected():
    analysis = FortiGateSourceReporter().analyze_source(EDGE_SOURCE)
    with pytest.raises(ValueError, match="topology context"):
        validate_config(analysis.extracted.config, derived=replace(analysis.derived, topology_context=None))
