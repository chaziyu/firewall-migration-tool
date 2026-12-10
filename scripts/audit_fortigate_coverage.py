"""Export Read Config extraction coverage for a folder of FortiGate backups."""

from __future__ import annotations

import argparse
import csv
import re
from collections import Counter
from pathlib import Path

from fwmigrate.collection.snapshot import sanitize_source
from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter

BACKUP_EXTENSIONS = {".conf", ".cfg"}
FORTIGATE_HEADER = re.compile(r"^\s*#config-version=(?:FG|FWF)", re.IGNORECASE | re.MULTILINE)
COVERAGE_FIELDS = (
    "source_path", "status", "source_records", "typed_objects", "source_only_records",
    "empty_sections", "model_gaps", "typed_with_additional_settings",
)
SUMMARY_FIELDS = (
    "source", "result", "error_type", "workbook", "coverage_paths", "source_records",
    "typed_records", "typed_with_additional_settings", "source_only_records",
    "empty_sections", "model_gaps",
)


def csv_cell(value: object) -> object:
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="Backup file or directory to scan recursively.")
    parser.add_argument("output", type=Path, help="New directory for the reports.")
    parser.add_argument("--profile", choices=("full", "fast"), default="full")
    args = parser.parse_args()

    source = args.source.resolve()
    single_file = source.is_file() and source.suffix.lower() in BACKUP_EXTENSIONS
    if not single_file and not source.is_dir():
        parser.error("Select a directory or a .conf/.cfg backup.")
    inputs = [source] if single_file else sorted(
        path for path in source.rglob("*") if path.is_file() and path.suffix.lower() in BACKUP_EXTENSIONS
    )
    if not inputs:
        parser.error("No .conf or .cfg files found.")
    if args.output.exists():
        parser.error("Select a new output directory.")
    args.output.mkdir(parents=True)
    workbooks = args.output / "workbooks"
    workbooks.mkdir()
    root = source.parent if single_file else source
    reporter = FortiGateSourceReporter()
    outcomes: Counter[str] = Counter()

    with (
        (args.output / "summary.csv").open("w", newline="", encoding="utf-8-sig") as summary_file,
        (args.output / "extraction-coverage.csv").open("w", newline="", encoding="utf-8-sig") as coverage_file,
    ):
        summary = csv.DictWriter(summary_file, fieldnames=SUMMARY_FIELDS)
        coverage = csv.DictWriter(coverage_file, fieldnames=("source", *COVERAGE_FIELDS))
        summary.writeheader()
        coverage.writeheader()
        for number, path in enumerate(inputs, start=1):
            label = path.relative_to(root).as_posix()
            row = {"source": csv_cell(label)}
            stage = "read"
            try:
                text = path.read_bytes().decode("utf-8")
                if not single_file and not FORTIGATE_HEADER.search(text):
                    row["result"] = "skipped_no_fortigate_header"
                else:
                    stage = "analysis"
                    analysis = reporter.analyze_source(sanitize_source("fortigate", text))
                    preview = reporter.build_preview(
                        analysis, include_source_commands=False, defer_details=True,
                    )
                    coverage_rows = preview["sections"]["extraction_coverage"]
                    for entry in coverage_rows:
                        coverage.writerow({key: csv_cell(value) for key, value in {"source": label, **entry}.items()})
                    counts = Counter(analysis.source_coverage[0])
                    row.update(
                        coverage_paths=len(coverage_rows),
                        source_records=counts.total(),
                        typed_records=counts["TYPED"] + counts["TYPED_WITH_RAW_EXTRA"],
                        typed_with_additional_settings=counts["TYPED_WITH_RAW_EXTRA"],
                        source_only_records=counts["SOURCE_ONLY"],
                        empty_sections=counts["EMPTY_SECTION"],
                        model_gaps=counts["MODEL_GAP"],
                    )
                    stage = "export"
                    workbook = workbooks / f"{number:03d}.xlsx"
                    with workbook.with_suffix(".tmp").open("wb") as destination:
                        reporter.export_excel(analysis, destination, profile=args.profile, source_name=path.name)
                    workbook.with_suffix(".tmp").replace(workbook)
                    row.update(result="ok", workbook=workbook.relative_to(args.output).as_posix())
            except Exception as exc:
                # An error may quote source configuration. Record only its type.
                row.update(result=f"{stage}_failed", error_type=type(exc).__name__)
                if stage == "export":
                    workbook.with_suffix(".tmp").unlink(missing_ok=True)
            summary.writerow(row)
            outcomes[row["result"]] += 1

    print(", ".join(f"{result}: {count}" for result, count in sorted(outcomes.items())))
    return int(outcomes["ok"] == 0 or any(result.endswith("_failed") for result in outcomes))


if __name__ == "__main__":
    raise SystemExit(main())
