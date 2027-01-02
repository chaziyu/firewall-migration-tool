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
)
from fwmigrate.source_reporting.object_relationships import palo_alto_address_references

from ..transform.objects.address import address_report_values, classify_address
from ..identity import source_identity
from ..relationships.associations import address_interface_associations
from .scopes import _scope_id


def build_address_rows(config, analysis, defer_details, source_row):
    address_kind_counts = defaultdict(int)
    address_scope_counts = defaultdict(int)
    if defer_details:
        addresses = []
        for item in config.objects.addresses:
            address_kind_counts[classify_address(item).address_kind.value] += 1
            address_scope_counts[_scope_id(item.scope)] += 1
    else:
        address_interfaces = address_interface_associations(config)
        address_references = palo_alto_address_references(
            config, analysis.relationships.reference_resolutions
        )
        addresses = []
        for item in config.objects.addresses:
            identity = source_identity(item)
            metadata = address_report_values(item)
            obj_id = metadata["object_id"]
            scope_str = _scope_id(item.scope)
            address_kind_counts[metadata["address_kind"]] += 1
            address_scope_counts[scope_str] += 1
            row = source_row(item)
            row.update(metadata)
            row["name"] = item.name
            row["incoming_references"] = address_references.get(obj_id, [])
            row["associated_interface"] = (
                ", ".join(address_interfaces.get(identity.record_key, ())) or None
            )
            addresses.append(row)
    return addresses, address_kind_counts, address_scope_counts


from fwmigrate.source_reporting.object_relationships import palo_alto_group_references


def build_group_service_rows(config, analysis, source_row):
    group_references = palo_alto_group_references(
        config, analysis.relationships.reference_resolutions
    )
    address_groups = []
    for item in config.objects.address_groups:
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
    for item in config.objects.services:
        protocols = [(name, getattr(item, name)) for name in ("tcp", "udp", "sctp") if getattr(item, name) is not None]
        row = source_row(item)
        row["object_id"] = address_object_id(("palo_alto", *row["source_identity"]))
        row["protocol"] = ", ".join(name for name, _ in protocols) or None
        for field in ("port", "source_port"):
            row[field] = (
                getattr(protocols[0][1], field) if len(protocols) == 1 else
                "; ".join(f"{name.upper()}: {getattr(value, field)}" for name, value in protocols
                          if getattr(value, field) is not None) or None
            )
        row["generated"] = False
        services.append(row)
    service_groups = []
    for item in config.objects.service_groups:
        row = source_row(item)
        row["generated"] = False
        row["object_id"] = address_object_id(("palo_alto", *row["source_identity"]))
        service_groups.append(row)
    return address_groups, services, service_groups
