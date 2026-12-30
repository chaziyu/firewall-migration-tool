"""Object domain validation rules (addresses, groups, services, schedules)."""

from __future__ import annotations

from ..collector import PANValidationCollector
from ..common.constraints import (
    validate_ip,
    validate_ip_wildcard,
    validate_non_recurring_range,
    validate_ports,
    validate_schedule_time_range,
)
from ..common.identity import check_duplicate_names
from ..context import PANValidationContext


def validate_objects(context: PANValidationContext, collector: PANValidationCollector) -> None:
    objs = context.config.objects
    for family, items in (
        ("tag", objs.tags),
        ("address", objs.addresses),
        ("address-group", objs.address_groups),
        ("service", objs.services),
        ("service-group", objs.service_groups),
        ("schedule", objs.schedules),
        ("application-group", objs.application_groups),
        ("application", objs.custom_applications),
        ("external-list", objs.external_lists),
        ("custom-url-category", objs.custom_url_categories),
    ):
        check_duplicate_names(collector, family, items)

    for address in objs.addresses:
        explicit_types = [
            field for field in ("ip_netmask", "ip_range", "ip_wildcard", "fqdn")
            if field in address.explicit_fields
        ]
        if len(explicit_types) > 1:
            collector.add(
                "error",
                "address",
                f"address has multiple explicit value types: {', '.join(explicit_types)}",
                address,
                "type",
                code="PAN_ADDRESS_TYPE_CONFLICT",
                evidence=", ".join(explicit_types),
            )
        for field in ("ip_netmask", "ip_range", "ip_wildcard"):
            value = getattr(address, field)
            valid = (
                (validate_ip_wildcard(value) if field == "ip_wildcard" else validate_ip(value))
                if value is not None
                else True
            )
            if value is not None and field in address.explicit_fields and not valid:
                collector.add(
                    "error",
                    "address",
                    f"malformed {field}: {value!r}",
                    address,
                    field,
                    code="PAN_INVALID_ADDRESS",
                    evidence=value,
                )

    for group in objs.address_groups:
        if {"static_members", "dynamic_filter"} <= group.explicit_fields:
            collector.add(
                "error",
                "address-group",
                "address group has both static and dynamic source branches",
                group,
                "group_type",
                code="PAN_ADDRESS_GROUP_CONFLICT",
            )

    for service in objs.services:
        if {"tcp", "udp"} <= service.explicit_fields:
            collector.add(
                "error",
                "service",
                "service has both TCP and UDP protocol branches",
                service,
                "protocol",
                code="PAN_SERVICE_PROTOCOL_CONFLICT",
            )
        for protocol in (service.tcp, service.udp):
            if protocol and protocol.port and not validate_ports(protocol.port, minimum=0):
                collector.add(
                    "error",
                    "service",
                    f"malformed port expression: {protocol.port!r}",
                    service,
                    "port",
                    code="PAN_INVALID_PORT_RANGE",
                    evidence=protocol.port,
                )
            if protocol and protocol.source_port and not validate_ports(protocol.source_port, minimum=0):
                collector.add(
                    "error",
                    "service",
                    f"malformed source port expression: {protocol.source_port!r}",
                    service,
                    "source_port",
                    code="PAN_INVALID_PORT_RANGE",
                    evidence=protocol.source_port,
                )

    for schedule in objs.schedules:
        recurring = schedule.recurring
        for value in recurring.daily or () if recurring else ():
            if not validate_schedule_time_range(value):
                collector.add(
                    "error",
                    "schedule",
                    f"malformed daily schedule range: {value!r}",
                    schedule,
                    "recurring.daily",
                    code="PAN_INVALID_SCHEDULE",
                    evidence=value,
                )
        for day, values in (recurring.weekly or {}).items() if recurring else ():
            for value in values:
                if not validate_schedule_time_range(value):
                    collector.add(
                        "error",
                        "schedule",
                        f"malformed weekly schedule range for {day}: {value!r}",
                        schedule,
                        f"recurring.weekly.{day}",
                        code="PAN_INVALID_SCHEDULE",
                        evidence=value,
                    )
        for value in schedule.non_recurring or ():
            if not validate_non_recurring_range(value):
                collector.add(
                    "error",
                    "schedule",
                    f"malformed non-recurring schedule range: {value!r}",
                    schedule,
                    "non_recurring",
                    code="PAN_INVALID_SCHEDULE",
                    evidence=value,
                )


__all__ = ["validate_objects"]
