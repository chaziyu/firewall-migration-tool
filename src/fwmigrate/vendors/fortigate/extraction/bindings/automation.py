"""Explicit extraction ownership for the automation domain."""

from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.automation.stitch import (
    extract_automation_configuration,
)
from fwmigrate.vendors.fortigate.extraction.binding import (
    ExtractionBinding,
    TypedSourceSpec,
)

BINDINGS = (
    ExtractionBinding(
        binding_id="automation.automation_configuration",
        order=126,
        domain="automation",
        handler=extract_automation_configuration,
        projections=(
            TypedSourceSpec("system automation-trigger", ("automation", "automation_triggers"), inventory_order=264),
            TypedSourceSpec(
                "system automation-trigger fields",
                ("automation", "automation_triggers"),
                nested_fields=("fields",),
                parent_fields=("name",),
                object_field="id",
                inventory_order=265,
            ),
            TypedSourceSpec("system automation-action", ("automation", "automation_actions"), inventory_order=266),
            TypedSourceSpec(
                "system automation-action http-headers",
                ("automation", "automation_actions"),
                nested_fields=("http_headers",),
                parent_fields=("name",),
                object_field="id",
                inventory_order=267,
            ),
            TypedSourceSpec("system automation-stitch", ("automation", "automation_stitches"), inventory_order=268),
            TypedSourceSpec(
                "system automation-stitch actions",
                ("automation", "automation_stitches"),
                nested_fields=("actions",),
                parent_fields=("name",),
                object_field="id",
                inventory_order=269,
            ),
        ),
    ),
)
