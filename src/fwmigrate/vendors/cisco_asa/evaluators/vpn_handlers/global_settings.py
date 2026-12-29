"""Legacy ASA global IPsec settings."""

from __future__ import annotations

from fwmigrate.sanitization.secret_redaction import sanitize_raw_text
from fwmigrate.vendors.cisco_asa.model.vpn import CiscoCryptoGlobalSetting
from fwmigrate.vendors.cisco_asa.sanitizer import sanitize_cisco_asa_source


def parse_legacy_crypto_setting(parser, line: str, line_number: int) -> bool:
    parts = line.split()
    negated = bool(parts and parts[0].lower() == "no")
    tokens = parts[1:] if negated else parts
    lower = [part.lower() for part in tokens]
    if lower[:3] == ["crypto", "isakmp", "nat-traversal"]:
        setting = "nat-traversal"
    elif not negated and lower[:3] == ["crypto", "ipsec", "df-bit"]:
        setting = "ipsec-df-bit"
    else:
        return False
    safe = sanitize_raw_text(line)
    record = CiscoCryptoGlobalSetting(
        name=f"{setting}:{line_number}", setting_type=setting,
        enabled=not negated if setting == "nat-traversal" else None,
        raw_lines=[safe], raw_line=safe, extraction_status="PARTIAL",
        requires_manual_review=False, source_attributes={"raw_command": safe},
        explicit_fields={"setting_type"},
    )
    valid = True
    if setting == "nat-traversal":
        args = tokens[3:]
        valid = (not args if negated else len(args) <= 1)
        if args and not negated:
            valid = len(args) == 1 and args[0].isdigit() and 10 <= int(args[0]) <= 3600
            if valid:
                record.keepalive_seconds = int(args[0])
                record.explicit_fields.add("keepalive_seconds")
        record.explicit_fields.add("enabled")
    else:
        valid = len(tokens) == 5 and lower[3] in {"clear-df", "copy-df", "set-df"}
        if valid:
            record.value, record.interface = lower[3], tokens[4]
            record.explicit_fields.update({"value", "interface"})
    if not valid:
        record.extraction_status = "PARSE_ERROR"
        record.requires_manual_review = True
        parser._record_diagnostic(line_number, safe, "Malformed legacy crypto setting", setting)
    parser.config.crypto_settings.append(parser._with_source_context(record, line_number))
    return True


def parse_trustpool_policy(parser, line: str, children: list[str], line_number: int) -> None:
    record = CiscoCryptoGlobalSetting(
        name=f"trustpool-policy:{line_number}", setting_type="trustpool-policy",
        raw_lines=[sanitize_raw_text(line)], extraction_status="PARTIAL",
        requires_manual_review=False, explicit_fields={"setting_type"},
    )
    for child in children:
        safe = sanitize_raw_text(sanitize_cisco_asa_source(child))
        record.raw_lines.append(safe)
        parts = safe.split()
        negated = bool(parts and parts[0].lower() == "no")
        tokens = parts[1:] if negated else parts
        if not tokens or tokens[0].lower() != "auto-import":
            record.raw_extra.setdefault("unmodeled_lines", []).append(safe)
            record.requires_manual_review = True
            continue
        record.auto_import_enabled = not negated
        record.explicit_fields.add("auto_import_enabled")
        index = 1
        while index < len(tokens) and not negated:
            key = tokens[index].lower()
            if key not in {"time", "url"} or index + 1 >= len(tokens):
                record.requires_manual_review = True
                record.raw_extra.setdefault("unmodeled_lines", []).append(safe)
                break
            value = tokens[index + 1]
            if key == "time":
                import re
                if not re.fullmatch(r"(?:[01]?\d|2[0-3]):[0-5]?\d:[0-5]?\d", value):
                    record.requires_manual_review = True
                    record.raw_extra.setdefault("unmodeled_lines", []).append(safe)
                    break
            field = f"auto_import_{key}"
            setattr(record, field, value)
            record.explicit_fields.add(field)
            index += 2
    parser.config.crypto_settings.append(parser._with_source_context(record, line_number))
