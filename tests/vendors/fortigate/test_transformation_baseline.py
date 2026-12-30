from __future__ import annotations

import json
from pathlib import Path

from scripts.benchmarks.fortigate_transformation_snapshot import capture
from scripts.benchmarks.fortigate_transformation_snapshot import DEFAULT_EVIDENCE_FIXTURES


ROOT = Path(__file__).resolve().parents[3]
BASELINE = ROOT / "scripts/benchmarks/baselines/fortigate_transformation_t1_snapshot.json"
DEFAULT_BASELINE = ROOT / "scripts/benchmarks/baselines/fortigate_transformation_t4_snapshot.json"


def test_transformation_snapshot_matches_pinned_baseline() -> None:
    expected = json.loads(BASELINE.read_text(encoding="utf-8"))
    assert capture(ROOT) == expected


def test_transformation_snapshot_is_deterministic() -> None:
    assert capture(ROOT) == capture(ROOT)


def test_exact_release_default_snapshot_matches_reviewed_output() -> None:
    expected = json.loads(DEFAULT_BASELINE.read_text(encoding="utf-8"))
    assert capture(ROOT, DEFAULT_EVIDENCE_FIXTURES) == expected
