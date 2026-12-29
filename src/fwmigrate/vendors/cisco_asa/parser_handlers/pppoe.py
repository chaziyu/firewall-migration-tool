"""ASA VPDN/PPPoE source definitions."""

from __future__ import annotations

from fwmigrate.sanitization.secret_redaction import sanitize_raw_text
from fwmigrate.vendors.cisco_asa.model.pppoe import CiscoVPDNGroup, CiscoVPDNUser


def parse_vpdn_setting(parser, line: str, line_number: int) -> bool:
    parts = line.split()
    lower = [part.lower() for part in parts]
    if lower[:2] == ["vpdn", "username"]:
        if len(parts) < 5 or lower[3] != "password":
            parser._record_diagnostic(line_number, "vpdn username [REDACTED]",
                                      "Malformed VPDN username command", "vpdn")
            return True
        encrypted = lower[-1] == "encrypted"
        safe = f"vpdn username {parts[2]} password [REDACTED]" + (" encrypted" if encrypted else "")
        record = CiscoVPDNUser(
            name=parts[2], password_present=True, encrypted=encrypted,
            source_order=line_number, raw_lines=[safe], extraction_status="PARTIAL",
            requires_manual_review=False, explicit_fields={"name", "password_present", "encrypted"},
        )
        parser.config.vpdn_users.append(parser._with_source_context(record, line_number))
        return True
    if lower[:2] != ["vpdn", "group"] or len(parts) < 3:
        return False
    context = parser._line_contexts.get(line_number)
    record = next((item for item in parser.config.vpdn_groups
                   if item.name == parts[2] and item.source_context == context), None)
    if record is None:
        record = CiscoVPDNGroup(name=parts[2], source_order=line_number,
                                extraction_status="PARTIAL", requires_manual_review=False)
        parser.config.vpdn_groups.append(parser._with_source_context(record, line_number))
    safe = sanitize_raw_text(line)
    record.raw_lines.append(safe)
    if lower[3:5] == ["request", "dialout"] and len(parts) == 6:
        record.request_dialout = parts[5]
        record.explicit_fields.add("request_dialout")
    elif lower[3:5] == ["ppp", "authentication"] and len(parts) == 6:
        record.authentication.append(parts[5])
        record.explicit_fields.add("authentication")
    elif lower[3:4] == ["localname"] and len(parts) == 5:
        record.localname = parts[4]
        record.explicit_fields.add("localname")
    else:
        record.requires_manual_review = True
        record.review_reasons.append("Unsupported VPDN group syntax")
        record.raw_extra.setdefault("unmodeled_lines", []).append(safe)
    return True
