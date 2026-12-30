"""Shared FortiGate system reporting projections."""

from __future__ import annotations

from collections import Counter

from ..model.identity.endpoint import FGFCTEMSEntry
from ..security.extraction import sanitize_source_attributes


def fctems_configuration_state(item: FGFCTEMSEntry) -> str:
    """Describe explicit connector evidence, not live registration or connectivity."""
    if item.server and item.server.strip():
        return "Server specified"
    if item.raw_extra or item.id is None:
        return "Review required"
    if item.explicit_fields or item.access_key_configured or item.name:
        return "Partial configuration"
    if item.source_has_content:
        # Unset-only or otherwise unmodeled structural evidence is not an empty slot.
        return "Review required"
    # Preserve directly constructed models with non-default values as well.
    if any(
        getattr(item, field) not in (None, "", [], {}, False)
        for field in type(item).model_fields
        if field
        not in {
            "id",
            "raw_extra",
            "explicit_fields",
            "unset_fields",
            "source_scope",
            "source_key",
            "source_parents",
            "source_has_content",
        }
    ):
        return "Partial configuration"
    return "Empty slot"


def fctems_inventory_counts(items) -> dict[str, int]:
    states = Counter(fctems_configuration_state(item) for item in items)
    return {
        "source_slots": len(items),
        "empty_slots": states["Empty slot"],
        "reportable_entries": len(items) - states["Empty slot"],
        "server_specified": states["Server specified"],
        "partial_configuration": states["Partial configuration"],
        "review_required": states["Review required"],
    }


def email_alert_records(config):
    """Keep SMTP transport and alert settings separately scoped in one report section."""
    for path, name, items in (
        ("alertemail setting", "Alert Settings", config.system.email_alert_settings),
        ("system email-server", "SMTP Server", config.system.email_servers),
    ):
        for item in items:
            yield path, name, item


def replacement_message_rows(records):
    """Project customized source evidence only; empty templates stay in diagnostics."""
    for record in records:
        parts = record.source_path.split(maxsplit=3)
        if len(parts) < 3 or parts[:2] != ["system", "replacemsg"] or not record.commands:
            continue
        name = record.object_name or (parts[3].strip('"') if len(parts) > 3 else None)
        if not name:
            continue
        # Use the sanitized source inventory, not unsanitized CLI or HTML rendering.
        values = sanitize_source_attributes(record.values, preserve_keys=True)
        yield {
            "name": name,
            "category": parts[2],
            "vdom": record.vdom,
            "source_path": record.source_path,
            "extraction_status": "SOURCE_ONLY",
            "format": values.get("format"),
            "header": values.get("header"),
            "settings": values,
            "start_line_number": record.start_line_number,
            "end_line_number": record.end_line_number,
        }
