"""FortiGate automation section declarations."""

from fwmigrate.vendors.fortigate.extraction.automation.stitch import (
    extract_automation_configuration,
)

from ..schema import SectionSpec, field_shapes, register_section

register_section(
    SectionSpec(
        path="system automation-trigger",
        cli_overrides=field_shapes(
            scalars=(
                "event-type",
                "fabric-event-name",
                "field",
                "filter",
                "interface",
                "ioc-level",
                "local-in-policy",
                "logid",
                "severity",
                "status",
                "system-event",
                "tag",
                "threshold",
                "timeframe",
                "trigger-type",
            ),
        ),
        destination=("automation", "automation_triggers"),
        inventory_order=264,
        handler=extract_automation_configuration,
        order=(126, 0),
    )
)

register_section(
    SectionSpec(
        path="system automation-trigger fields",
        cli_overrides=field_shapes(
            scalars=(
                "id",
                "required",
                "value",
            ),
        ),
        destination=("automation", "automation_triggers"),
        identity="id",
        inventory_order=265,
        nested_fields=("fields",),
        parent_fields=("name",),
        owner="system automation-trigger",
    )
)

register_section(
    SectionSpec(
        path="system automation-action",
        cli_overrides=field_shapes(
            scalars=(
                "action-type",
                "email-body",
                "email-subject",
                "email-to",
                "http-body",
                "http-headers",
                "http-url",
                "message",
                "method",
                "protocol",
                "required",
                "script",
                "security-tag",
                "status",
                "url",
            ),
            integers=("delay",),
        ),
        destination=("automation", "automation_actions"),
        inventory_order=266,
        owner="system automation-trigger",
    )
)

register_section(
    SectionSpec(
        path="system automation-action http-headers",
        cli_overrides=field_shapes(
            scalars=(
                "key",
                "value",
            ),
        ),
        destination=("automation", "automation_actions"),
        identity="id",
        inventory_order=267,
        nested_fields=("http_headers",),
        parent_fields=("name",),
        owner="system automation-trigger",
    )
)

register_section(
    SectionSpec(
        path="system automation-stitch",
        cli_overrides=field_shapes(
            scalars=(
                "description",
                "status",
                "trigger",
            ),
        ),
        destination=("automation", "automation_stitches"),
        inventory_order=268,
        owner="system automation-trigger",
    )
)

register_section(
    SectionSpec(
        path="system automation-stitch actions",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "required",
            ),
            integers=("delay",),
        ),
        destination=("automation", "automation_stitches"),
        identity="id",
        inventory_order=269,
        nested_fields=("actions",),
        parent_fields=("name",),
        owner="system automation-trigger",
    )
)
