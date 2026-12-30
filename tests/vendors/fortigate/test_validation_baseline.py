"""Historical V1 contracts for synthetic FortiGate validation outputs."""
import json
from pathlib import Path

from scripts.benchmarks.fortigate_validation_snapshot import DEFAULT_CASES, capture, inventory, matches_reviewed_delta

ROOT = Path(__file__).resolve().parents[3]
BASELINE = ROOT / 'docs/baselines'


def test_validation_public_snapshot_matches_v1():
    expected = json.loads((BASELINE / 'fortigate_validation_v1_snapshot.json').read_text(encoding='utf-8'))
    delta = json.loads((BASELINE / 'fortigate_validation_v6_cli_delta.json').read_text(encoding='utf-8'))
    assert matches_reviewed_delta(expected, capture(ROOT), delta)


def test_validation_inventory_is_classified():
    sites = inventory(ROOT)['sites']
    assert sites
    assert all(site['owner'] and site['evidence'] and site['conditions'] for site in sites)
    assert all((ROOT / site['representative_test']).is_file() for site in sites)
    assert len({(site['file'], site['line']) for site in sites}) == len(sites)


def test_validation_snapshot_has_empty_and_edge_cases():
    expected = json.loads((BASELINE / 'fortigate_validation_v1_snapshot.json').read_text(encoding='utf-8'))
    assert set(expected['cases']) == set(DEFAULT_CASES)
    assert not expected['cases']['validation-empty']['issues']
    assert expected['cases']['validation-edge-unknown']['issues']
    assert all(case['excel']['fast']['sheets'] and case['excel']['full']['sheets']
               for case in expected['cases'].values())


def test_validation_reuses_prepared_derived_and_preserves_source():
    from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter
    from fwmigrate.vendors.fortigate.validation.validator import validate_config
    from scripts.benchmarks.fortigate_validation_snapshot import EDGE_SOURCE

    analysis = FortiGateSourceReporter().analyze_source(EDGE_SOURCE)
    config = analysis.extracted.config
    before = config.model_dump()
    assert validate_config(config, derived=analysis.derived).issues == analysis.validation.issues
    assert config.model_dump() == before
