"""Fingerprint synthetic FortiGate extraction and public output contracts."""

from __future__ import annotations

import argparse
import io
import json
from pathlib import Path

from pydantic import BaseModel

from scripts.benchmarks.benchmark_fortigate_extraction import synthetic_source
from scripts.benchmarks.reporting_parity import _digest, _workbook
from fwmigrate.conversion.fortigate_to_palo_alto import FortiGateToPaloAltoPlanner
from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter


def _source_value(value):
    # Include internal identity fields excluded from the public model dump.
    if isinstance(value, BaseModel):
        return {name: _source_value(getattr(value, name)) for name in type(value).model_fields}
    if isinstance(value, (tuple, list)):
        return [_source_value(item) for item in value]
    if isinstance(value, dict):
        return {key: _source_value(item) for key, item in value.items()}
    return value


def snapshot() -> dict:
    reporter = FortiGateSourceReporter()
    planner = FortiGateToPaloAltoPlanner()
    result = {}
    for shape in ("single", "multi-vdom", "repeated", "mixed"):
        analysis = reporter.analyze_source(synthetic_source(shape, 12))
        extracted = analysis.extracted
        workbook = io.BytesIO()
        reporter.export_excel(analysis, workbook, profile="fast", source_name="synthetic.conf")
        result[shape] = {
            "typed": _digest(_source_value(extracted.config)),
            "inventory": _digest(extracted.source_objects),
            "metadata": _digest(extracted.source_metadata),
            "coverage": _digest(analysis.source_coverage),
            "derived": _digest(analysis.derived),
            "validation": _digest(analysis.validation),
            "preview": _digest(reporter.build_preview(analysis)),
            "deferred_preview": _digest(reporter.build_preview(analysis, defer_details=True)),
            "workbook": _digest(_workbook(workbook.getvalue())),
            "conversion": _digest(planner.plan(extracted.config, analysis.derived)),
        }
    return result


def path_snapshot() -> dict:
    """Fingerprint every registered path using the inventory's synthetic probe."""
    from scripts.audits.audit_fortigate_extraction import _probe_source
    from fwmigrate.vendors.fortigate.extraction.coverage import build_typed_source_inventory
    from fwmigrate.vendors.fortigate.extraction.registry import TYPED_SECTIONS
    from fwmigrate.vendors.fortigate.extraction.extractor import extract_fortigate_config
    from fwmigrate.vendors.fortigate.parser import parse_fortigate_config

    specs = {spec.path: spec for spec in TYPED_SECTIONS}
    result = {}
    for path in specs:
        with parse_fortigate_config(_probe_source(path, specs)) as tree:
            extracted = extract_fortigate_config(tree)
        result[path] = _digest((
            _source_value(extracted.config), extracted.source_objects, extracted.source_metadata,
            build_typed_source_inventory(extracted.config, source_paths={path}),
        ))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--compare", type=Path)
    parser.add_argument("--all-paths", action="store_true")
    args = parser.parse_args()
    result = path_snapshot() if args.all_paths else snapshot()
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.compare:
        expected = json.loads(args.compare.read_text(encoding="utf-8"))
        if result != expected:
            changed = [shape for shape in result if result[shape] != expected.get(shape)]
            raise SystemExit(f"Changed synthetic snapshots: {', '.join(changed)}")
        print("Synthetic extraction snapshots match")


if __name__ == "__main__":
    main()
