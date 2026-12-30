"""Capture deterministic FortiGate reporting contracts using synthetic inputs only."""
from __future__ import annotations

import argparse
import hashlib
import io
import json
from pathlib import Path
from typing import Any

from openpyxl import load_workbook

from scripts.benchmarks.fortigate_relationships_snapshot import (
    _fingerprint,
    _plain,
    _plan_summary,
)
from scripts.benchmarks.fortigate_validation_snapshot import DEFAULT_CASES, ROOT, sources


def _logical_workbook_shape(payload: bytes) -> dict[str, Any]:
    """Compare workbook logical contents rather than ZIP bytes."""
    workbook = load_workbook(io.BytesIO(payload), read_only=True, data_only=False)
    sheets = []
    for sheet in workbook.worksheets:
        cells = []
        headers: list[Any] = []
        for row_idx, row in enumerate(sheet.iter_rows(), start=1):
            generated_label_column = next(
                (cell.column for cell in row if cell.value == "Generated UTC"),
                None,
            )
            if row_idx == 3:
                headers = [_plain(cell.value) for cell in row]
            for cell in row:
                if cell.value is None:
                    continue
                value = (
                    "<volatile-generated-time>"
                    if (generated_label_column is not None and cell.column > generated_label_column)
                    else _plain(cell.value)
                )
                cells.append((cell.coordinate, value))
        sheets.append(
            {
                "name": sheet.title,
                "dimensions": sheet.calculate_dimension(force=True),
                "header_count": len(headers),
                "cell_fingerprint": _fingerprint(cells),
                "populated_cells": len(cells),
            }
        )
    workbook.close()
    return {
        "sheet_count": len(sheets),
        "sheet_order": [sheet["name"] for sheet in sheets],
        "sheets": sheets,
    }


def capture(root: Path = ROOT, names: tuple[str, ...] = DEFAULT_CASES) -> dict[str, Any]:
    from fwmigrate.application.source.preview import DEFERRED_PREVIEW_SECTIONS_BY_VENDOR
    from fwmigrate.conversion.fortigate_to_palo_alto.planner import FortiGateToPaloAltoPlanner
    from fwmigrate.conversion.fortigate_to_palo_alto.rendering.renderer import PANSetRenderer
    from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter

    reporter = FortiGateSourceReporter()
    detail_sections = tuple(DEFERRED_PREVIEW_SECTIONS_BY_VENDOR.get("fortigate", ()))
    cases: dict[str, Any] = {}
    for name, source in sources(root, names).items():
        analysis = reporter.analyze_source(source)
        validation = analysis.validation
        issues = [
            (i.severity.value, i.domain, i.vdom, i.object_name, i.field, i.message)
            for i in validation.issues
        ]
        full_web = reporter.build_preview(analysis, defer_details=False)
        deferred_web = reporter.build_preview(analysis, defer_details=True)
        deferred_no_cmd = reporter.build_preview(
            analysis, defer_details=True, include_source_commands=False
        )
        details: dict[str, str] = {}
        for section in detail_sections:
            details[section] = _fingerprint(
                reporter.build_preview(analysis, detail_section=section)
            )
        details["source_inventory:no_commands"] = _fingerprint(
            reporter.build_preview(
                analysis,
                detail_section="source_inventory",
                include_source_commands=False,
            )
        )
        workbooks: dict[str, Any] = {}
        for profile in ("fast", "full"):
            output = io.BytesIO()
            reporter.export_excel(analysis, output, profile=profile, source_name=name)
            workbooks[profile] = _logical_workbook_shape(output.getvalue())
        plan = FortiGateToPaloAltoPlanner().plan(analysis.extracted.config, analysis.derived)
        rendered = PANSetRenderer().render(plan)
        cases[name] = {
            "source_sha256": hashlib.sha256(source.encode("utf-8")).hexdigest(),
            "validation": {
                "issue_count": len(issues),
                "errors": validation.error_count,
                "warnings": validation.warning_count,
                "issues_fingerprint": _fingerprint(issues),
            },
            "full_web": _fingerprint(full_web),
            "deferred_web": _fingerprint(deferred_web),
            "deferred_no_commands": _fingerprint(deferred_no_cmd),
            "detail_web": details,
            "excel": workbooks,
            "conversion": {
                "plan": _fingerprint(_plan_summary(plan)),
                "commands": _fingerprint(rendered.commands),
                "report": _fingerprint(rendered.report),
            },
        }
    return json.loads(json.dumps({"schema_version": 1, "cases": cases}, ensure_ascii=False))


def _diff_snapshots(expected: dict[str, Any], actual: dict[str, Any]) -> list[str]:
    diffs: list[str] = []
    if expected.get("schema_version") != actual.get("schema_version"):
        diffs.append("schema_version differs")
        return diffs
    exp_cases = expected.get("cases", {})
    act_cases = actual.get("cases", {})
    for name in sorted(set(exp_cases) | set(act_cases)):
        if name not in exp_cases:
            diffs.append(f"+ case {name}")
            continue
        if name not in act_cases:
            diffs.append(f"- case {name}")
            continue
        old, new = exp_cases[name], act_cases[name]
        for key in sorted(set(old) | set(new)):
            if old.get(key) != new.get(key):
                if key == "detail_web" and isinstance(old.get(key), dict) and isinstance(new.get(key), dict):
                    changed = [
                        sec for sec in sorted(set(old[key]) | set(new[key]))
                        if old[key].get(sec) != new[key].get(sec)
                    ]
                    diffs.append(f"{name}.detail_web changed: {', '.join(changed)}")
                elif key == "excel" and isinstance(old.get(key), dict) and isinstance(new.get(key), dict):
                    for profile in ("fast", "full"):
                        if old[key].get(profile) != new[key].get(profile):
                            old_sheets = {s["name"]: s for s in old[key].get(profile, {}).get("sheets", [])}
                            new_sheets = {s["name"]: s for s in new[key].get(profile, {}).get("sheets", [])}
                            changed = [
                                s for s in sorted(set(old_sheets) | set(new_sheets))
                                if old_sheets.get(s) != new_sheets.get(s)
                            ]
                            diffs.append(f"{name}.excel.{profile} changed: {', '.join(changed)}")
                else:
                    diffs.append(f"{name}.{key} differs")
    return diffs


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--fixtures", nargs="+", default=list(DEFAULT_CASES))
    parser.add_argument("--output", type=Path)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    data = capture(args.root, tuple(args.fixtures))
    payload = json.dumps(data, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    if args.compare:
        expected = json.loads(args.compare.read_text(encoding="utf-8"))
        diffs = _diff_snapshots(expected, data)
        if diffs:
            raise SystemExit("Reporting baseline differs:\n" + "\n".join(diffs))
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(payload, encoding="utf-8")
    elif not args.compare:
        print(payload, end="")


if __name__ == "__main__":
    main()
