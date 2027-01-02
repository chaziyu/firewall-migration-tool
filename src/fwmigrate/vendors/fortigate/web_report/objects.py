"""Object-domain web report builders for FortiGate addresses, services, and schedules."""

from __future__ import annotations

from typing import Any

from fwmigrate.source_reporting.address_presentation import address_object_id
from fwmigrate.source_reporting.object_relationships import fortigate_address_references, fortigate_group_references, fortigate_owner_id
from ..derived import DerivedViews
from ..model.config import FortiGateConfig
from ..validation.index import ValidationIssueIndex
from ..reporting.service_projection import project_service_groups
from .sections import _address_rows
from .shared import _messages, _review, _source_details, _source_rows


def build_address_group_rows(
    config: FortiGateConfig, derived: DerivedViews, issue_index: ValidationIssueIndex,
) -> list[dict[str, Any]]:
    """Build address-group rows from existing core relationships."""
    address_group_references = fortigate_group_references(config, derived.references)
    address_groups = []
    for item in config.objects.address_groups:
        rel_members = address_group_references.get((item.vdom, item.name, item.address_family), [])
        resolved_member_count = 0
        unresolved_member_count = 0
        for edge in rel_members:
            if edge["reference_type"] == "group_membership":
                if edge["resolution_status"] == "resolved":
                    resolved_member_count += 1
                else:
                    unresolved_member_count += 1
        address_groups.append(
            {
                "name": item.name,
                "object_id": address_object_id(
                    (
                        "fortigate",
                        item.vdom,
                        "firewall addrgrp6" if item.address_family == "ipv6" else "firewall addrgrp",
                        item.address_family,
                        item.name,
                        0,
                    )
                ),
                "vdom": item.vdom,
                "address_family": item.address_family,
                "members": list(item.members) if item.members is not None else None,
                "exclude_members": list(item.exclude_members) if item.exclude_members is not None else None,
                "exclusion_enabled": str(item.exclude or "").lower() == "enable",
                "relationship_members": rel_members,
                "configured_member_count": len(item.members or ()),
                "resolved_member_count": resolved_member_count,
                "unresolved_member_count": unresolved_member_count,
                "comment": item.comment,
                "review": _review(
                    _messages(
                        issue_index,
                        vdom=item.vdom,
                        names=(item.name,),
                        domains=("address_group", "address_group6"),
                    )
                ),
            }
        )
    return address_groups


def build_service_rows(derived: DerivedViews, issue_index: ValidationIssueIndex, service_rows) -> list[dict[str, Any]]:
    """Build normalized service rows without building unrelated sections."""
    return [
        {
            "name": item.name,
            "source_name": item.source_name,
            "object_id": fortigate_owner_id("services", item, i),
            "vdom": item.vdom,
            "protocol": item.protocol,
            "port": item.port,
            "source_port": item.source_port,
            "protocol_number": item.protocol_number,
            "icmp_type": item.icmp_type,
            "icmp_code": item.icmp_code,
            "generated": item.generated,
            "comment": item.comment,
            "review": _review(
                _messages(
                    issue_index,
                    vdom=item.vdom,
                    names=(item.source_name, item.name),
                    domains=("service",),
                )
            ),
        }
        for i, item in enumerate(service_rows[0])
    ]


def build_object_sections(
    config: FortiGateConfig,
    derived: DerivedViews,
    issue_index: ValidationIssueIndex,
    *,
    version: str | None,
    defer_details: bool,
    service_rows,
) -> dict[str, Any]:
    """Build object, service, and schedule presentation sections."""
    addresses = (
        []
        if defer_details
        else _address_rows(
            config,
            issue_index,
            version,
            fortigate_address_references(config, derived.references),
            semantics=derived.address_semantics,
        )
    )

    address_groups = [] if defer_details else build_address_group_rows(config, derived, issue_index)
    services = [] if defer_details else build_service_rows(derived, issue_index, service_rows)

    projected_groups = project_service_groups(derived.services) if defer_details else service_rows[1]
    service_groups = [
        {
            "name": item.name,
            "vdom": item.vdom,
            "members": list(item.members) if item.members is not None else None,
            "object_id": fortigate_owner_id("service_groups", item, i),
            "generated": item.generated,
            "comment": item.comment,
            "review": _review(
                _messages(
                    issue_index,
                    vdom=item.vdom,
                    names=(item.name,),
                    domains=("service_group", "service"),
                )
            ),
        }
        for i, item in enumerate(projected_groups)
    ]

    schedules = [
        {
            "name": item.name,
            "type": "one-time",
            "vdom": item.vdom,
            "start": item.start,
            "end": item.end,
            "start_utc": item.start_utc,
            "end_utc": item.end_utc,
            "expiration_days": item.expiration_days,
            "review": _review(_messages(issue_index, vdom=item.vdom, names=(item.name,), domains=("schedule", "schedule_onetime"))),
        }
        for item in config.objects.one_time_schedules
    ] + [
        {
            "name": item.name,
            "type": "recurring",
            "vdom": item.vdom,
            "days": list(item.days),
            "start": item.start,
            "end": item.end,
            "review": _review(_messages(issue_index, vdom=item.vdom, names=(item.name,), domains=("schedule", "schedule_recurring"))),
        }
        for item in config.objects.recurring_schedules
    ]

    schedule_groups = [
        {
            "name": item.name,
            "vdom": item.vdom,
            "members": list(item.members),
            "review": _review(_messages(issue_index, vdom=item.vdom, names=(item.name,), domains=("schedule_group",))),
        }
        for item in config.objects.schedule_groups
    ]

    for i, (item, row) in enumerate(zip((*config.objects.one_time_schedules, *config.objects.recurring_schedules), schedules)):
        row["object_id"] = fortigate_owner_id("schedules", item, i)
    for i, (item, row) in enumerate(zip(config.objects.schedule_groups, schedule_groups)):
        row["object_id"] = fortigate_owner_id("schedule_groups", item, i)

    return {
        "addresses": addresses,
        "address_groups": address_groups,
        "services": services,
        "service_groups": service_groups,
        "schedules": schedules,
        "schedule_groups": schedule_groups,
        "wildcard_fqdns": _source_rows(config.objects.wildcard_fqdns, ("name", "vdom", "wildcard_fqdn", "comment")),
        "address6_templates": _source_rows(
            config.objects.address_templates_ipv6,
            ("name", "vdom", "ip6", "subnet_segment_count", "fabric_object", "segments"),
        ),
        "proxy_addresses": [_source_details(item) for item in config.objects.proxy_addresses],
        "multicast_addresses": [_source_details(item) for item in config.objects.multicast_addresses],
    }
