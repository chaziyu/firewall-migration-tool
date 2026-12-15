"""Create a deterministic, value-free Juniper source extraction coverage audit."""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter
from pathlib import Path
from typing import Any

from fwmigrate.vendors.juniper_srx.source_analysis import extract_juniper_source
from fwmigrate.sanitization.secret_redaction import sanitize_raw_text
from fwmigrate.vendors.juniper_srx.builtin_applications import (
    APPLICATION_CATALOG_METADATA,
    UNVERIFIED_APPLICATION_EXAMPLES,
)


CLASSIFICATION = {
    "EXTRACTED": "TYPED",
    "PARTIAL": "MIXED",
    "SOURCE_ONLY": "SOURCE_ONLY",
    "UNSUPPORTED": "UNSUPPORTED",
    "PARSE_ERROR": "PARSE_ERROR",
    "UNKNOWN": "MODEL_GAP",
    "IGNORED": "SOURCE_ONLY",
}


def _safe_status(value: Any) -> str:
    return str(getattr(value, "value", value) or "MODEL_GAP")


def _command_rows(analysis: Any) -> list[dict[str, Any]]:
    rows = []
    for item in analysis.inventory_items:
        for command in item.commands:
            status = _safe_status(command.status)
            rows.append({
                "section": sanitize_raw_text(item.source_path),
                "context": sanitize_raw_text(command.source_context or "root"),
                "line": command.line_number,
                "status": status,
                "classification": CLASSIFICATION.get(status, "MODEL_GAP"),
                "handler": command.parser_handler or "",
                "manual_review": bool(command.requires_manual_review),
            })
    return rows


def _count_source_attributes(value: Any) -> tuple[int, int]:
    """Count records with source-only attributes without exposing attribute values."""
    records = 0
    attributes = 0
    if hasattr(value, "model_dump"):
        value = value.model_dump(mode="python")
    if isinstance(value, dict):
        for key, child in value.items():
            if key == "source_attributes" and isinstance(child, dict):
                records += bool(child)
                attributes += len(child)
            else:
                nested_records, nested_attributes = _count_source_attributes(child)
                records += nested_records
                attributes += nested_attributes
    elif isinstance(value, (list, tuple)):
        for child in value:
            nested_records, nested_attributes = _count_source_attributes(child)
            records += nested_records
            attributes += nested_attributes
    return records, attributes


def audit_source(source: str, *, source_version: str | None = None,
                 platform: str | None = None, context: str | None = None,
                 collection_completeness: str = "unknown") -> tuple[list[dict[str, Any]], dict[str, Any]]:
    analysis = extract_juniper_source(source)
    rows = _command_rows(analysis)
    classes = Counter({name: 0 for name in (
        "TYPED", "TYPED_WITH_RAW_EXTRA", "MIXED", "SOURCE_ONLY", "UNSUPPORTED",
        "PARSE_ERROR", "MODEL_GAP",
    )})
    classes.update(row["classification"] for row in rows)
    statuses = Counter(row["status"] for row in rows)
    by_context: dict[str, Counter[str]] = {}
    by_section: dict[str, Counter[str]] = {}
    for row in rows:
        by_context.setdefault(row["context"], Counter())[row["status"]] += 1
        by_section.setdefault(row["section"], Counter())[row["status"]] += 1
    unresolved = Counter(item.expected_type for item in analysis.derived.dependencies
                         if item.result in {"UNRESOLVED", "AMBIGUOUS", "UNVERIFIED", "VERSION_UNSUPPORTED"})
    raw_records, raw_fields = _count_source_attributes(analysis.config)
    inherited = analysis.derived.inheritance_view.get("effective_statements", ())
    summary = {
        "vendor": "juniper_srx",
        "application_catalog": {
            **APPLICATION_CATALOG_METADATA,
            "unverified_examples": list(UNVERIFIED_APPLICATION_EXAMPLES),
        },
        "source_version": source_version,
        "platform": platform,
        "context": context or "root",
        "collection_completeness": collection_completeness,
        "source_format": analysis.source_format,
        "original_command_count": len(rows),
        "classification_counts": dict(sorted(classes.items())),
        "extraction_status_counts": dict(sorted(statuses.items())),
        "extraction_status_by_context": {
            key: dict(sorted(value.items())) for key, value in sorted(by_context.items())
        },
        "extraction_status_by_section": {
            key: dict(sorted(value.items())) for key, value in sorted(by_section.items())
        },
        "inherited_effective_statement_count": sum(
            item.get("origin") == "inherited-group" for item in inherited
        ),
        "inactive_statement_count": len(analysis.derived.inheritance_view.get("inactive_hierarchies", ())),
        "source_attribute_record_count": raw_records,
        "source_attribute_field_count": raw_fields,
        "unresolved_reference_counts_by_type": dict(sorted(unresolved.items())),
        "unresolved_reference_count": sum(unresolved.values()),
        "unsupported_or_parse_error_count": sum(
            count for status, count in statuses.items()
            if status in {"UNSUPPORTED", "PARSE_ERROR", "UNKNOWN"}
        ),
        "parse_error_count": statuses.get("PARSE_ERROR", 0),
        "model_gap_count": classes.get("MODEL_GAP", 0),
        "coverage_classification_note": (
            "TYPED_WITH_RAW_EXTRA requires reliable field-to-command evidence and is not inferred "
            "from section status; such rows remain MIXED until that evidence is available."
        ),
    }
    return rows, summary


def write_audit(rows: list[dict[str, Any]], summary: dict[str, Any], csv_path: Path,
                json_path: Path) -> None:
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.parent.mkdir(parents=True, exist_ok=True)
    fields = ("section", "context", "line", "status", "classification", "handler", "manual_review")
    with csv_path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    json_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="Local Junos configuration file")
    parser.add_argument("--source-version")
    parser.add_argument("--platform")
    parser.add_argument("--context", help="Source context when known")
    parser.add_argument("--collection-completeness", choices=("complete", "partial", "unknown"), default="unknown")
    parser.add_argument("--csv", type=Path, required=True, help="Output command-level CSV")
    parser.add_argument("--json", type=Path, required=True, help="Output summary JSON")
    args = parser.parse_args()
    source = args.source.read_text(encoding="utf-8", errors="replace")
    rows, summary = audit_source(source, source_version=args.source_version, platform=args.platform,
                                 context=args.context, collection_completeness=args.collection_completeness)
    write_audit(rows, summary, args.csv, args.json)
    print(json.dumps({"commands": len(rows), "csv": str(args.csv), "json": str(args.json)}, sort_keys=True))


if __name__ == "__main__":
    main()
