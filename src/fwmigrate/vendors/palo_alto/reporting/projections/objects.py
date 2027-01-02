"""Object domain report projections (addresses, groups, services, schedules, tags)."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from ..common.evidence import format_review_reasons
from ..common.identity import report_scope_id
from ...identity import source_identity


def project_addresses(context) -> Iterable[dict[str, Any]]:
    addr_interfaces = (
        context.relationships.address_interfaces
        if context.relationships is not None and context.relationships.address_interfaces is not None
        else {}
    )
    transformed = context.transformations.addresses if context.transformations is not None else {}
    for item in context.config.objects.addresses:
        identity = source_identity(item)
        semantics = transformed.get(identity)
        yield {
            "name": item.name,
            "scope": report_scope_id(item),
            "source_path": item.source_path,
            "address_kind": (
                semantics.address_kind.value
                if semantics and hasattr(semantics.address_kind, "value")
                else str(semantics.address_kind) if semantics else "unknown"
            ),
            "normalized_value": semantics.normalized_value if semantics else None,
            "source_value": semantics.source_value if semantics else None,
            "address_family": semantics.literal_ip_family if semantics else None,
            "interfaces": addr_interfaces.get(identity.record_key, ()),
            "review": format_review_reasons(context, item),
            "source_identity": list(identity),
        }


def project_address_groups(context) -> Iterable[dict[str, Any]]:
    for item in context.config.objects.address_groups:
        yield {
            "name": item.name,
            "scope": report_scope_id(item),
            "source_path": item.source_path,
            "static_members": tuple(item.static_members or ()),
            "dynamic_filter": item.dynamic_filter,
            "tags": tuple(item.tags or ()),
            "review": format_review_reasons(context, item),
        }


def project_services(context) -> Iterable[dict[str, Any]]:
    service_result = context.transformations.services if context.transformations is not None else None
    derived_services = service_result.services if service_result is not None else ()
    for item in derived_services:
        yield {
            "name": item.name,
            "scope": report_scope_id(item),
            "source_path": item.source_path,
            "protocols": [
                {
                    "protocol": proto.protocol,
                    "destination_ports": proto.destination_ports,
                    "source_ports": proto.source_ports,
                }
                for proto in item.protocols
            ],
        }


def project_schedules(context) -> Iterable[dict[str, Any]]:
    schedules = context.transformations.schedules if context.transformations is not None else ()
    for item in schedules:
        yield {
            "name": item.name,
            "scope": report_scope_id(item),
            "source_path": item.source_path,
            "kind": item.kind,
            "daily": item.daily,
            "weekly": dict(item.weekly),
            "non_recurring": item.non_recurring,
        }


__all__ = [
    "project_address_groups",
    "project_addresses",
    "project_schedules",
    "project_services",
]
