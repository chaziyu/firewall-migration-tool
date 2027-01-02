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

from ..reporting.projections.objects import (
    project_address_groups,
    project_addresses,
    project_services,
)
from .scopes import _scope_id


def build_address_rows(config, analysis, defer_details, source_row, report_context):
    address_kind_counts = defaultdict(int)
    address_scope_counts = defaultdict(int)
    if defer_details:
        addresses = []
        for item, row in zip(config.objects.addresses, project_addresses(report_context), strict=True):
            address_kind_counts[row["address_kind"]] += 1
            address_scope_counts[_scope_id(item.scope)] += 1
    else:
        address_references = palo_alto_address_references(
            config, analysis.relationships.reference_resolutions
        )
        addresses = []
        for item, projection in zip(config.objects.addresses, project_addresses(report_context), strict=True):
            metadata = projection["presentation"]
            obj_id = metadata["object_id"]
            scope_str = _scope_id(item.scope)
            address_kind_counts[metadata["address_kind"]] += 1
            address_scope_counts[scope_str] += 1
            row = source_row(item)
            row.update(metadata)
            row["name"] = item.name
            row["incoming_references"] = address_references.get(obj_id, [])
            row["associated_interface"] = (
                ", ".join(projection["interfaces"]) or None
            )
            addresses.append(row)
    return addresses, address_kind_counts, address_scope_counts


from fwmigrate.source_reporting.object_relationships import palo_alto_group_references


def build_group_service_rows(config, analysis, source_row, report_context):
    group_references = palo_alto_group_references(
        config, analysis.relationships.reference_resolutions
    )
    address_groups = []
    for item, projection in zip(config.objects.address_groups, project_address_groups(report_context), strict=True):
        edges = group_references.get((_scope_id(item.scope), item.name or ""), [])
        row = source_row(item)
        row["object_id"] = address_object_id(("palo_alto", *row["source_identity"]))
        row["members"] = projection["static_members"]
        row["address_family"] = None
        row["exclude_members"] = []
        row["group_type"] = (
            "dynamic"
            if projection["dynamic_filter"] is not None
            else "static"
            if projection["static_members"] is not None
            else "unknown"
        )
        row["relationship_members"] = edges
        row["configured_member_count"] = len(projection["static_members"] or ())
        row["resolved_member_count"] = sum(
            edge["resolution_status"] == "resolved" for edge in edges
        )
        row["unresolved_member_count"] = sum(
            edge["resolution_status"] != "resolved" for edge in edges
        )
        row["membership_completeness"] = (
            "runtime_dependent" if projection["dynamic_filter"] is not None else "source_configured"
        )
        address_groups.append(row)
    services = []
    for item, projection in zip(config.objects.services, project_services(report_context), strict=True):
        protocols = [
            (semantic["protocol"], getattr(item, semantic["protocol"]))
            for semantic in projection["protocols"]
        ]
        row = source_row(item)
        row["object_id"] = address_object_id(("palo_alto", *row["source_identity"]))
        row["protocol"] = ", ".join(semantic["protocol"] for semantic in projection["protocols"]) or None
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
