"""ASA global NetFlow collector configuration."""

from __future__ import annotations

from fwmigrate.sanitization.secret_redaction import sanitize_raw_text
from fwmigrate.vendors.cisco_asa.model.management import CiscoManagementSetting


def parse_flow_export_destination(parser, line: str, line_number: int) -> bool:
    parts = line.split()
    negated = bool(parts and parts[0].lower() == "no")
    tokens = parts[1:] if negated else parts
    if [part.lower() for part in tokens[:2]] != ["flow-export", "destination"]:
        return False
    safe = sanitize_raw_text(line)
    record = CiscoManagementSetting(
        name=f"source-setting:{line_number}", setting="flow-export destination",
        negated=negated, enabled=not negated, values=tokens[2:], raw_line=safe,
        raw_lines=[safe], source_order=line_number, extraction_status="PARTIAL",
        requires_manual_review=False, source_attributes={"raw_command": safe},
        explicit_fields={"setting", "negated", "enabled", "values"},
    )
    if len(tokens) == 5 and tokens[4].isdigit() and 1 <= int(tokens[4]) <= 65535:
        record.numeric_value = int(tokens[4])
        record.explicit_fields.add("numeric_value")
        record.source_attributes.update(interface=tokens[2], collector=tokens[3])
    else:
        record.extraction_status = "PARSE_ERROR"
        record.requires_manual_review = True
        record.review_reasons.append("Malformed flow-export destination")
        parser._record_diagnostic(line_number, safe, record.review_reasons[-1], "flow-export")
    parser.config.management_settings.append(parser._with_source_context(record, line_number))
    return True
