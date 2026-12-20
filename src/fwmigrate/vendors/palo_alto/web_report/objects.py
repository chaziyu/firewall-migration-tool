from __future__ import annotations


def build_inventory_rows(*, analysis, records, scope_fields):
    return [
        {
            "extraction_status": analysis.accounting.inventory_status(record),
            "kind": record.kind,
            "source_path": record.source_path,
            "name": record.name,
            "source_order": record.source_order,
            "values": record.values,
            **scope_fields(record),
        }
        for record in records
    ]


from collections import defaultdict

from fwmigrate.source_reporting.address_presentation import (
    address_object_id,
    project_address,
)
from fwmigrate.source_reporting.object_relationships import palo_alto_address_references

from ..address_semantics import classify_address
from ..identity import source_identity
from ..relationships.address_interfaces import address_interface_associations
from .scopes import _scope_id


def build_address_rows(config, analysis, defer_details, source_row):
    address_kind_counts = defaultdict(int)
    address_scope_counts = defaultdict(int)
    if defer_details:
        addresses = []
        for item in config.addresses:
            address_kind_counts[classify_address(item).address_kind.value] += 1
            address_scope_counts[_scope_id(item.scope)] += 1
    else:
        address_interfaces = address_interface_associations(config)
        address_references = palo_alto_address_references(
            config, analysis.derived.reference_resolutions
        )
        addresses = []
        for item in config.addresses:
            identity = source_identity(item)
            semantics = classify_address(item)
            pan_identity = ("palo_alto", *identity)
            obj_id = address_object_id(pan_identity)
            scope_str = _scope_id(item.scope)
            address_kind_counts[semantics.address_kind.value] += 1
            address_scope_counts[scope_str] += 1
            row = source_row(item)
            row["object_id"] = obj_id
            row["incoming_references"] = address_references.get(obj_id, [])
            row.update(
                project_address(
                    vendor="palo_alto",
                    identity=pan_identity,
                    name=item.name or "",
                    scope_id=scope_str,
                    source_section="address",
                    source_path=item.source_path,
                    source_type=semantics.effective_vendor_type,
                    configured_family=None,
                    semantics=semantics,
                )
            )
            val = item.ip_netmask or item.ip_range or item.ip_wildcard or item.fqdn
            row["name"] = item.name
            row["value"] = val
            row["type"] = next(
                (
                    field
                    for field in ("ip_netmask", "ip_range", "ip_wildcard", "fqdn")
                    if getattr(item, field)
                ),
                None,
            )
            row["address_family"] = (
                "IPv6"
                if ":" in (item.ip_netmask or item.ip_range or item.ip_wildcard or "")
                else "IPv4"
                if (item.ip_netmask or item.ip_range or item.ip_wildcard)
                else None
            )
            row["associated_interface"] = (
                ", ".join(address_interfaces.get(identity[:4], ())) or None
            )
            addresses.append(row)
    return addresses, address_kind_counts, address_scope_counts


from fwmigrate.source_reporting.object_relationships import palo_alto_group_references


def build_group_service_rows(config, analysis, source_row):
    group_references = palo_alto_group_references(
        config, analysis.derived.reference_resolutions
    )
    address_groups = []
    for item in config.address_groups:
        edges = group_references.get((_scope_id(item.scope), item.name or ""), [])
        dynamic = item.dynamic_filter is not None
        row = source_row(item)
        row["object_id"] = address_object_id(("palo_alto", *row["source_identity"]))
        row["members"] = item.static_members
        row["address_family"] = None
        row["exclude_members"] = []
        row["group_type"] = (
            "dynamic"
            if dynamic
            else "static"
            if item.static_members is not None
            else "unknown"
        )
        row["relationship_members"] = edges
        row["configured_member_count"] = len(item.static_members or ())
        row["resolved_member_count"] = sum(
            edge["resolution_status"] == "resolved" for edge in edges
        )
        row["unresolved_member_count"] = sum(
            edge["resolution_status"] != "resolved" for edge in edges
        )
        row["membership_completeness"] = (
            "runtime_dependent" if dynamic else "source_configured"
        )
        address_groups.append(row)
    services = []
    for item in config.services:
        protocol = item.tcp or item.udp
        row = source_row(item)
        row["object_id"] = address_object_id(("palo_alto", *row["source_identity"]))
        row["protocol"] = "tcp" if item.tcp else "udp" if item.udp else None
        row["port"] = protocol.port if protocol else None
        row["source_port"] = protocol.source_port if protocol else None
        row["generated"] = False
        services.append(row)
    service_groups = []
    for item in config.service_groups:
        row = source_row(item)
        row["generated"] = False
        row["object_id"] = address_object_id(("palo_alto", *row["source_identity"]))
        service_groups.append(row)
    return address_groups, services, service_groups
