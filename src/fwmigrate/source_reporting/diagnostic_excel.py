"""Full-workbook projection of the same diagnostic rows used by preview."""
import json

from .excel_style import append_report_row


def write_diagnostic_coverage(workbook, rows):
    keys = ("source_path", "status", "source_records", "typed_objects", "source_only_records",
            "model_gaps", "occurrences", "measurement_unit", "measurement_basis", "status_counts",
            "source_statuses", "path_rollup_status",
            "source_context", "source_plane", "target", "verification", "applicability", "reason")
    sheet = workbook.create_sheet("Diagnostic Coverage")
    append_report_row(sheet, tuple(key.replace("_", " ").title() for key in keys))
    for row in rows:
        row = {**row, "status": row.get("diagnostic_status", row.get("status"))}
        append_report_row(sheet, tuple(json.dumps(row[key], ensure_ascii=False, default=str)
                                       if isinstance(row.get(key), (dict, list, tuple)) else row.get(key)
                                       for key in keys))


def write_diagnostic_inventory(workbook, rows):
    """Write the shared identity and status columns; native evidence remains in its existing sheets."""
    keys = ("source_path", "name", "extraction_status", "source_record_id", "source_id", "source_type",
            "source_context", "source_plane", "measurement_unit", "verification", "applicability")
    sheet = workbook.create_sheet("Diagnostic Inventory")
    append_report_row(sheet, tuple(key.replace("_", " ").title() for key in keys))
    for row in rows:
        row = {**row, "extraction_status": row.get("diagnostic_status", row.get("extraction_status", row.get("status")))}
        append_report_row(sheet, tuple(row.get(key) for key in keys))
