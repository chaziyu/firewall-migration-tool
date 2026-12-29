"""ASA inspection regular expression definitions."""

from __future__ import annotations

from fwmigrate.sanitization.secret_redaction import sanitize_raw_text
from fwmigrate.vendors.cisco_asa.model.mpf import CiscoRegexPattern


def parse_regex_definition(parser, line: str, line_number: int) -> bool:
    parts = line.split(maxsplit=2)
    if not parts or parts[0].lower() != "regex":
        return False
    safe = sanitize_raw_text(line)
    if len(parts) != 3:
        parser._record_diagnostic(line_number, safe, "Malformed regex definition", "regex")
        return True
    pattern = sanitize_raw_text(parts[2])
    if len(pattern) >= 2 and pattern[0] == pattern[-1] and pattern[0] in {'"', "'"}:
        pattern = pattern[1:-1]
    record = CiscoRegexPattern(
        name=parts[1], pattern=pattern, source_order=line_number, raw_lines=[safe],
        extraction_status="EXTRACTED", requires_manual_review=False,
        explicit_fields={"name", "pattern"},
    )
    parser.config.regex_patterns.append(parser._with_source_context(record, line_number))
    return True
