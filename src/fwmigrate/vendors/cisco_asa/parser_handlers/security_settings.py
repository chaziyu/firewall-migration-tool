"""Explicit ASA administrative password and TLS settings."""

from __future__ import annotations

import re

from fwmigrate.sanitization.secret_redaction import sanitize_raw_text
from fwmigrate.vendors.cisco_asa.model.management import CiscoManagementSetting

_PASSWORD_NUMERIC = {
    "minimum-length", "minimum-changes", "minimum-lowercase", "minimum-uppercase",
    "minimum-numeric", "minimum-special", "lifetime",
}
_SSL_SETTINGS = {
    "server-version", "client-version", "server-max-version", "client-max-version",
    "cipher", "encryption",
}
_SERVICE_SWITCHES = {
    "resetinbound", "resetoutbound", "resetoutside", "password-recovery", "sw-reset-button", "call-home",
}


def parse_security_setting(parser, line: str, line_number: int) -> bool:
    """Capture recognized global settings without assuming defaults or target equivalence."""
    parts = line.split()
    negated = bool(parts and parts[0].lower() == "no")
    tokens = parts[1:] if negated else parts
    lower = [token.lower() for token in tokens]
    numeric = False
    if len(lower) >= 2 and lower[0] == "banner" and lower[1] in {"exec", "login", "motd", "asdm"}:
        safe = sanitize_raw_text(line)
        text = safe.split(maxsplit=3 if negated else 2)
        record = CiscoManagementSetting(
            name=f"source-setting:{line_number}", setting=" ".join(lower[:2]),
            negated=negated, values=[text[-1]] if not negated and len(text) == 3 else [],
            raw_line=safe, raw_lines=[safe], source_order=line_number,
            extraction_status="PARTIAL", requires_manual_review=False,
            source_attributes={"raw_command": safe}, explicit_fields={"setting", "negated", "values"},
        )
        if not negated and len(tokens) < 3:
            record.extraction_status = "PARSE_ERROR"
            record.requires_manual_review = True
            parser._record_diagnostic(line_number, safe, "Missing banner text", "banner")
        parser.config.management_settings.append(parser._with_source_context(record, line_number))
        return True
    if lower[:1] == ["passwd"]:
        # The login password is never retained in the source model.
        safe = "no passwd" if negated else "passwd [REDACTED]" + (" encrypted" if lower[-1:] == ["encrypted"] else "")
        present = not negated and len(tokens) > 1 and lower[1] != "encrypted"
        record = CiscoManagementSetting(
            name=f"source-setting:{line_number}", setting="passwd", negated=negated,
            password_present=present, encrypted=not negated and lower[-1:] == ["encrypted"],
            raw_line=safe, raw_lines=[safe], source_order=line_number,
            extraction_status="PARTIAL", requires_manual_review=False,
            source_attributes={"raw_command": safe, "password_present": present,
                               "encrypted": not negated and lower[-1:] == ["encrypted"]},
            explicit_fields={"setting", "negated", "password_present", "encrypted"},
        )
        if not negated and not present:
            record.extraction_status = "PARSE_ERROR"
            record.requires_manual_review = True
            parser._record_diagnostic(line_number, safe, "Missing passwd value", "passwd")
        parser.config.management_settings.append(parser._with_source_context(record, line_number))
        return True
    if lower[:5] == ["aaa", "local", "authentication", "attempts", "max-fail"]:
        setting, values, numeric = "aaa local authentication attempts max-fail", tokens[5:], True
    elif lower[:4] == ["ip", "verify", "reverse-path", "interface"]:
        setting, values = "ip verify reverse-path", tokens[4:]
    elif lower == ["ssh", "stricthostkeycheck"]:
        setting, values = "ssh stricthostkeycheck", []
    elif len(lower) >= 2 and lower[0] == "service" and lower[1] in _SERVICE_SWITCHES:
        setting, values = " ".join(lower[:2]), tokens[2:]
    elif len(lower) >= 2 and lower[0] == "password-policy" and lower[1] in _PASSWORD_NUMERIC:
        setting, values, numeric = " ".join(lower[:2]), tokens[2:], True
    elif len(lower) >= 2 and lower[0] == "ssl" and lower[1] in _SSL_SETTINGS:
        setting, values = " ".join(lower[:2]), tokens[2:]
    else:
        return False

    safe = sanitize_raw_text(line)
    record = CiscoManagementSetting(
        name=f"source-setting:{line_number}", setting=setting, negated=negated,
        enabled=(not negated) if setting == "ip verify reverse-path" or setting.startswith(("ssh ", "service ")) else False if negated else None,
        values=values, raw_line=safe,
        raw_lines=[safe], source_order=line_number, extraction_status="PARTIAL",
        requires_manual_review=False, source_attributes={"raw_command": safe},
        explicit_fields={"setting", "negated", "values"},
    )
    if numeric and not negated:
        if len(values) == 1 and re.fullmatch(r"[0-9]+", values[0]):
            record.numeric_value = int(values[0])
            record.explicit_fields.add("numeric_value")
        else:
            record.extraction_status = "PARSE_ERROR"
            record.requires_manual_review = True
            record.review_reasons.append("Malformed numeric security setting")
            parser._record_diagnostic(line_number, safe, record.review_reasons[-1], setting)
    elif setting == "ip verify reverse-path" and len(values) != 1:
        record.extraction_status = "PARSE_ERROR"
        record.requires_manual_review = True
        record.review_reasons.append("Malformed reverse-path interface setting")
        parser._record_diagnostic(line_number, safe, record.review_reasons[-1], setting)
    elif not negated and not values and not setting.startswith(("ssh ", "service ")):
        record.extraction_status = "PARSE_ERROR"
        record.requires_manual_review = True
        record.review_reasons.append("Missing security setting value")
        parser._record_diagnostic(line_number, safe, record.review_reasons[-1], setting)
    parser.config.management_settings.append(parser._with_source_context(record, line_number))
    return True
