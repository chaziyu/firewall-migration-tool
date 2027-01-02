"""Network domain report projections (interfaces, zones, SD-WAN)."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from ..common.evidence import format_review_reasons
from ..common.identity import report_scope_id
from ...identity import source_identity


def project_interfaces(context) -> Iterable[dict[str, Any]]:
    mgmt = context.relationships.management_access if context.relationships is not None else None
    source_by_id = {
        source_identity(entry): entry
        for entry in (*context.config.network.interfaces, *context.config.network.interface_units)
    }
    for item in context.relationships.interface_topology:
        row: dict[str, Any] = {
            "name": item.interface,
            "source_identity": list(item.source_identity),
            "scope": item.scope,
            "kind": item.kind,
            "parent": item.parent,
            "zones": item.zones,
            "virtual_routers": item.virtual_routers,
            "imported_vsys": item.imported_vsys,
            "aggregate": item.aggregate,
            "physical_interfaces": item.physical_interfaces,
            "attached_tunnels": item.attached_tunnels,
            "ipv4_addresses": item.ipv4_addresses,
            "ipv6_addresses": item.ipv6_addresses,
            "management_profile": item.management_profile,
            "issues": item.issues,
        }
        if mgmt is not None:
            row.update(mgmt.fields(source_by_id.get(item.source_identity)))
        yield row


def project_zones(context) -> Iterable[dict[str, Any]]:
    for zone in context.config.network.zones:
        yield {
            "name": zone.name,
            "scope": report_scope_id(zone),
            "source_path": zone.source_path,
            "mode": getattr(zone, "mode", None),
            "members": tuple(zone.members or ()),
            "zone_protection_profile": zone.zone_protection_profile,
            "review": format_review_reasons(context, zone),
        }


__all__ = ["project_interfaces", "project_zones"]
