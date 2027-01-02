from __future__ import annotations

from typing import Any

from fwmigrate.source_reporting.address_presentation import address_object_id
from fwmigrate.source_reporting.route_relationships import pan_router_id
from fwmigrate.source_reporting.system_relationships import pan_management_id

from fwmigrate.vendors.palo_alto.model.config import get_panos_collection
from ..identity import source_identity
from ..relationships.topology import pan_topology_object_id
from ..reporting.projections.collections import project_source_collection
from ..reporting.projections.network import project_interfaces
from ..reporting.projections.routing import project_static_routes


_REPORT_SECTION_TO_COLLECTION = {
    "gp_clientless_apps": "globalprotect_clientless_apps",
    "gp_clientless_app_groups": "globalprotect_clientless_app_groups",
    "gp_mdms": "globalprotect_mdms",
    "gp_app_crypto_profiles": "globalprotect_app_crypto_profiles",
    "snmptrap_server_profiles": "snmp_trap_server_profiles",
}


def source_rows_with_relationships(
    section_name: str,
    *,
    config,
    relationship_section_families,
    relationships_by_id,
    report_context,
) -> list[dict[str, Any]]:
    family = relationship_section_families.get(section_name)
    collection_name = _REPORT_SECTION_TO_COLLECTION.get(section_name, section_name)
    result = []
    for i, (item, row) in enumerate(zip(
        get_panos_collection(config, collection_name),
        project_source_collection(report_context, collection_name),
        strict=True,
    )):
        if section_name == "management_profiles":
            row["object_id"] = pan_management_id(item)
        if section_name in ("virtual_routers", "logical_routers"):
            row["object_id"] = pan_router_id(item, section_name, i)
        if section_name in ("zones", "schedules", "application_groups"):
            row["object_id"] = address_object_id(("palo_alto", *row["source_identity"]))
        if family:
            object_id = pan_topology_object_id(family, item)
            edges = relationships_by_id.get(object_id, ())
            if edges:
                row.update(
                    {
                        "topology_id": object_id,
                        "topology_relationships": edges,
                        "topology_issues": tuple(
                            edge.get("reason") or str(edge.get("status", "")).lower()
                            for edge in edges
                            if edge.get("status") not in {"RESOLVED", "SOURCE_ONLY"}
                        ),
                    }
                )
        result.append(row)
    return result


from collections import defaultdict
from dataclasses import fields

from fwmigrate.source_reporting.route_relationships import (
    pan_interface_id,
    pan_route_id,
)

from ..relationships.associations import InterfaceManagementAccess
from .scopes import _scope_id


def build_network_rows(config, analysis, source_row, scope_fields, report_context):
    interface_projection = {
        tuple(row["source_identity"]): row
        for row in project_interfaces(report_context)
    }
    route_projection = {
        tuple(row["source_identity"]): row
        for row in project_static_routes(report_context)
    }
    interface_by_identity = {
        source_identity(item): item
        for item in [*config.network.interfaces, *config.network.interface_units]
        if item.name
    }
    topology_relationships = analysis.relationships.topology_relationships
    relationships_by_id: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for edge in topology_relationships:
        edge_row = {f.name: getattr(edge, f.name) for f in fields(edge)}
        relationships_by_id[edge.source_id].append(edge_row)
        if edge.target_id:
            relationships_by_id[edge.target_id].append(edge_row)
    management_access = InterfaceManagementAccess(config.network.management_profiles)

    interface_rows: list[dict[str, Any]] = []
    interface_depths: dict[str, int] = {}
    for item in analysis.relationships.interface_topology:
        source = interface_by_identity.get(item.source_identity)
        semantic = interface_projection.get(tuple(item.source_identity), {})
        row = {
            **(source_row(source) if source else {"scope": item.scope}),
            "name": item.interface,
            "display_name": item.interface,
            "kind": semantic.get("kind", item.kind),
            "object_family": item.object_family,
            "ip": semantic.get("ipv4_addresses", item.ipv4_addresses),
            "zone": semantic.get("zones", item.zones),
            "parent": item.parent,
            **management_access.fields(source),
            "virtual_routers": semantic.get("virtual_routers", item.virtual_routers),
            "imported_vsys": semantic.get("imported_vsys", item.imported_vsys),
            "aggregate": semantic.get("aggregate", item.aggregate),
            "declared_aggregate": item.declared_aggregate,
            "aggregate_members": item.aggregate_members,
            "physical_interfaces": item.physical_interfaces,
            "status": "SOURCE_ONLY"
            if item.object_family == "interface-placeholder"
            else "EXTRACTED",
            "topology_id": item.topology_id,
            "topology_parent_id": item.topology_parent_id,
            "topology_child_count": item.topology_child_count,
            "topology_depth": item.topology_depth,
            "topology_relation_type": item.parent_relation,
            "topology_issues": semantic.get("issues", item.issues),
            "review": semantic.get("issues", item.issues),
            "topology_relationships": relationships_by_id.get(item.topology_id, []),
        }
        if source is not None:
            row["object_id"] = pan_interface_id(source)
        interface_rows.append(row)
        interface_depths[item.topology_id] = item.topology_depth
    topology_by_key = {
        (item.scope, item.interface): item
        for item in analysis.relationships.interface_topology
    }
    vpn_tunnels = []
    topology_rows_by_id = {row["topology_id"]: row for row in interface_rows}
    for item in config.vpn.ipsec_tunnels:
        topology = topology_by_key.get((_scope_id(item.scope), item.tunnel_interface))
        tunnel_id = pan_topology_object_id("ipsec-tunnel", item)
        binding = next(
            (
                edge
                for edge in topology_relationships
                if edge.source_id == tunnel_id
                and edge.relation_type == "ipsec-tunnel-interface"
            ),
            None,
        )
        parent_id = (
            binding.target_id if binding and binding.status == "RESOLVED" else None
        )
        issues = tuple(
            edge.reason or edge.status.lower()
            for edge in topology_relationships
            if edge.source_id == tunnel_id and edge.status != "RESOLVED"
        )
        vpn_row = {
            **source_row(item),
            "name": item.name,
            "display_name": item.name,
            "kind": "vpn",
            "object_family": "ipsec-tunnel",
            "interface": item.tunnel_interface,
            "ike_gateways": item.ike_gateways,
            "ipsec_crypto_profile": item.ipsec_crypto_profile,
            "key_type": item.key_type,
            "manual_key_interface": item.manual_key_interface,
            "manual_key_local_ip": item.manual_key_local_ip,
            "manual_key_local_floating_ip": item.manual_key_local_floating_ip,
            "topology_id": tunnel_id,
            "topology_parent_id": parent_id,
            "topology_child_count": 0,
            "topology_depth": interface_depths.get(parent_id, -1) + 1
            if parent_id
            else 0,
            "topology_relation_type": binding.relation_type
            if binding and parent_id
            else None,
            "topology_issues": issues,
            "topology_relationships": relationships_by_id.get(tunnel_id, []),
            "parent": topology.interface if topology and parent_id else None,
            "physical_interfaces": (),
            "topology_path": topology.path if topology else (),
        }
        interface_rows.append(vpn_row)
        if parent_id in topology_rows_by_id:
            topology_rows_by_id[parent_id]["topology_child_count"] += 1
        vpn_tunnels.append(
            {
                **source_row(item),
                "name": item.name,
                "interface": item.tunnel_interface,
                "ike_gateways": item.ike_gateways,
                "ipsec_crypto_profile": item.ipsec_crypto_profile,
                "key_type": item.key_type,
                "manual_key_interface": item.manual_key_interface,
                "manual_key_local_ip": item.manual_key_local_ip,
                "manual_key_local_floating_ip": item.manual_key_local_floating_ip,
                "topology_path": topology.path if topology else (),
                "topology_id": tunnel_id,
                "topology_relationships": relationships_by_id.get(tunnel_id, []),
            }
        )
    for gateway in config.vpn.globalprotect_gateways:
        gateway_id = pan_topology_object_id("globalprotect-gateway", gateway)
        gateway_edges = [
            edge for edge in topology_relationships if edge.source_id == gateway_id
        ]
        tunnel_edge = next(
            (
                edge
                for edge in gateway_edges
                if edge.relation_type == "globalprotect-tunnel-interface"
            ),
            None,
        )
        if not gateway_edges and str(gateway.tunnel_mode or "").strip().lower() not in {
            "yes",
            "true",
            "1",
        }:
            continue
        parent_id = (
            tunnel_edge.target_id
            if tunnel_edge and tunnel_edge.status == "RESOLVED"
            else None
        )
        parent = topology_rows_by_id.get(parent_id)
        issues = tuple(
            edge.reason or edge.status.lower()
            for edge in gateway_edges
            if edge.status != "RESOLVED"
        )
        gp_row = {
            **source_row(gateway),
            "name": gateway.name,
            "display_name": gateway.name,
            "kind": "vpn",
            "object_family": "globalprotect-gateway",
            "interface": tunnel_edge.target_name if tunnel_edge else None,
            "topology_id": gateway_id,
            "topology_parent_id": parent_id,
            "topology_child_count": 0,
            "topology_depth": interface_depths.get(parent_id, -1) + 1
            if parent_id
            else 0,
            "topology_relation_type": tunnel_edge.relation_type
            if tunnel_edge and parent_id
            else None,
            "topology_issues": issues,
            "topology_relationships": relationships_by_id.get(gateway_id, []),
            "parent": parent.get("name") if parent else None,
            "physical_interfaces": (),
            "topology_path": parent.get("topology_path", ()) if parent else (),
        }
        interface_rows.append(gp_row)
        if parent_id in topology_rows_by_id:
            topology_rows_by_id[parent_id]["topology_child_count"] += 1
    routes = []
    for ri, router in enumerate(config.routing.virtual_routers):
        for si, item in enumerate(router.static_routes or ()):
            semantic = route_projection[tuple(source_identity(item))]
            routes.append(
                {
                    **source_row(item),
                    "object_id": pan_route_id(router, item, ri, si),
                    "route_id": semantic["name"],
                    "destination": semantic["destination"],
                    "gateway": semantic["nexthop_ip_address"] or semantic["nexthop"],
                    "device": semantic["interface"],
                    "distance": item.admin_distance,
                    "status": "EXTRACTED",
                    **scope_fields(router),
                    "router_type": semantic["router_type"],
                    "router": semantic["router_name"],
                    "vrf": semantic["vrf_name"],
                }
            )
    for ri, router in enumerate(config.routing.logical_routers):
        for vi, vrf in enumerate(router.vrfs or ()):
            for si, item in enumerate(vrf.static_routes or ()):
                semantic = route_projection[tuple(source_identity(item))]
                routes.append(
                    {
                        **source_row(item),
                        "object_id": pan_route_id(router, item, ri, si, vi),
                        "route_id": semantic["name"],
                        "destination": semantic["destination"],
                        "gateway": semantic["nexthop_ip_address"] or semantic["nexthop"],
                        "device": semantic["interface"],
                        "distance": item.admin_distance,
                        "status": "EXTRACTED",
                        **scope_fields(router),
                        "router_type": semantic["router_type"],
                        "router": semantic["router_name"],
                        "vrf": semantic["vrf_name"],
                    }
                )
    return (
        interface_rows,
        topology_relationships,
        relationships_by_id,
        vpn_tunnels,
        routes,
    )
