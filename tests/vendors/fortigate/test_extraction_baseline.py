"""E1 inventory and synthetic contract baselines for extraction refactoring."""

import json
import os
import subprocess
import sys
from pathlib import Path

from scripts.audits.audit_fortigate_extraction import OUTPUT, build_inventory
from fwmigrate.vendors.fortigate.extraction.coverage import supports_path
from fwmigrate.vendors.fortigate.extraction.extractor import extract_fortigate_config
from fwmigrate.vendors.fortigate.parser import parse_fortigate_config

ROOT = Path(__file__).resolve().parents[3]


def test_all_registered_paths_have_matching_synthetic_coverage():
    actual = json.dumps(build_inventory(), indent=2, ensure_ascii=True) + "\n"
    assert actual == OUTPUT.read_text(encoding="utf-8")


def test_unregistered_nested_source_remains_in_inventory():
    source = """config firewall unknown-synthetic
 edit example
  config children
   edit child
    set future value
   next
  end
 next
end
"""
    result = extract_fortigate_config(parse_fortigate_config(source))
    paths = [record.source_path for record in result.source_objects]
    assert paths == ["firewall unknown-synthetic", "firewall unknown-synthetic children"]
    assert not any(supports_path(path) for path in paths)


def test_synthetic_snapshot_matches_native_and_python(tmp_path):
    baseline = ROOT / "scripts/benchmarks/baselines/fortigate_extraction_e1_snapshot.json"
    for mode in ("auto", "off"):
        env = {**os.environ, "PYTHONHASHSEED": "0", "FWMIGRATE_NATIVE_MODE": mode}
        subprocess.run(
            [sys.executable, "-m", "scripts.benchmarks.fortigate_extraction_snapshot",
             "--output", str(tmp_path / f"{mode}.json"), "--compare", str(baseline)],
            cwd=ROOT, env=env, check=True, capture_output=True, text=True,
        )
        subprocess.run(
            [sys.executable, "-m", "scripts.benchmarks.fortigate_extraction_snapshot", "--all-paths",
             "--output", str(tmp_path / f"{mode}-paths.json"), "--compare",
             str(ROOT / "scripts/benchmarks/baselines/fortigate_extraction_e1_paths.json")],
            cwd=ROOT, env=env, check=True, capture_output=True, text=True,
        )
