"""Historical V1 contracts for synthetic FortiGate validation outputs."""
import json
from pathlib import Path

from scripts.benchmarks.fortigate_validation_snapshot import capture, matches_reviewed_delta

ROOT = Path(__file__).resolve().parents[3]
BASELINE = ROOT / 'docs/baselines'


def test_validation_public_snapshot_matches_v1():
    expected = json.loads((BASELINE / 'fortigate_validation_v1_snapshot.json').read_text(encoding='utf-8'))
    delta = json.loads((BASELINE / 'fortigate_validation_v7_occurrence_delta.json').read_text(encoding='utf-8'))
    assert matches_reviewed_delta(expected, capture(ROOT), delta)


def test_validation_reuses_prepared_derived_and_preserves_source():
    from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter
    from fwmigrate.vendors.fortigate.validation.validator import validate_config
    from scripts.benchmarks.fortigate_validation_snapshot import EDGE_SOURCE

    analysis = FortiGateSourceReporter().analyze_source(EDGE_SOURCE)
    config = analysis.extracted.config
    before = config.model_dump()
    assert not hasattr(analysis.derived, "extraction")
    assert validate_config(
        config,
        derived=analysis.derived,
        extracted=analysis.extracted,
    ).issues == analysis.validation.issues
    assert config.model_dump() == before
