"""ASA Smart Call Home profile source definitions."""

from __future__ import annotations

from fwmigrate.sanitization.secret_redaction import sanitize_raw_text
from fwmigrate.vendors.cisco_asa.model.management import CiscoCallHomeProfile
from fwmigrate.vendors.cisco_asa.sanitizer import sanitize_cisco_asa_source


def parse_call_home_block(parser, lines: list[str], index: int) -> int:
    profile = None
    profile_indent = 0
    cursor = index + 1
    while cursor < len(lines) and lines[cursor][:1].isspace() and not lines[cursor].strip().startswith("!"):
        safe = sanitize_raw_text(sanitize_cisco_asa_source(lines[cursor].strip()))
        parts = safe.split()
        lower = [part.lower() for part in parts]
        if lower[:1] == ["profile"] and len(parts) == 2:
            profile_indent = len(lines[cursor]) - len(lines[cursor].lstrip())
            profile = CiscoCallHomeProfile(
                name=parts[1], raw_lines=["call-home", safe], extraction_status="PARTIAL",
                requires_manual_review=False, explicit_fields={"name"},
            )
            parser.config.call_home_profiles.append(parser._with_source_context(profile, cursor + 1))
        elif profile is not None and len(lines[cursor]) - len(lines[cursor].lstrip()) > profile_indent:
            profile.raw_lines.append(safe)
            if lower[:3] == ["destination", "address", "email"] and len(parts) == 4:
                profile.destination_emails.append(parts[3])
                profile.explicit_fields.add("destination_emails")
            elif lower[:3] == ["destination", "address", "http"] and len(parts) in {4, 6}:
                profile.destination_urls.append(parts[3])
                profile.explicit_fields.add("destination_urls")
                if len(parts) == 6 and lower[4] == "reference-identity":
                    profile.reference_identities.append(parts[5])
                    profile.explicit_fields.add("reference_identities")
                elif len(parts) == 6:
                    profile.requires_manual_review = True
                    profile.raw_extra.setdefault("unmodeled_lines", []).append(safe)
            elif lower[:2] == ["destination", "transport-method"] and len(parts) == 3:
                profile.transport_methods.append(parts[2])
                profile.explicit_fields.add("transport_methods")
            elif lower[:1] == ["subscribe-to-alert-group"] and len(parts) > 1:
                profile.alert_subscriptions.append(" ".join(parts[1:]))
                profile.explicit_fields.add("alert_subscriptions")
            elif lower in (["active"], ["no", "active"]):
                profile.enabled = lower == ["active"]
                profile.explicit_fields.add("enabled")
            else:
                profile.requires_manual_review = True
                profile.raw_extra.setdefault("unmodeled_lines", []).append(safe)
        else:
            profile = None
        cursor += 1
    return cursor
