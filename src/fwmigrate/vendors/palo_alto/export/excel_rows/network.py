"""PAN-OS Excel row builders (network)."""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Iterator
import json


from .shared import (
    _PANExcelContext,
    _base,
    _scope_key,
    _reference_evidence,
    _text,
)


def _virtual_router_rows(context: _PANExcelContext) -> Iterator[dict[str, Any]]:
    fields = {"Interfaces": "interfaces", "BGP": "bgp", "OSPF": "ospf", "OSPFv3": "ospfv3", "RIP": "rip",
              "ECMP": "ecmp", "Admin Distances": "admin_dists"}
    for item in context.config.routing.virtual_routers:
        row = _base(context, item, "virtual-router")
        row.update({header: _text(getattr(item, attribute, None)) for header, attribute in fields.items()})
        profiles = item.redistribution_profiles or ()
        row["Redistribution Profiles"] = "; ".join(
            _text({"name": profile.name, "priority": profile.priority, "action": profile.action,
                   "filter": {"type": profile.filter_type, "interfaces": profile.interfaces,
                              "destinations": profile.destinations}})
            for profile in profiles
        ) if profiles else None
        yield row

def _sdwan_interface_binding_rows(context: _PANExcelContext) -> Iterator[dict[str, Any]]:
    fields = ("sdwan_enabled", "ipv6_sdwan_enabled", "sdwan_interface_profile", "upstream_nat")
    for item in (*context.config.network.interfaces, *context.config.network.interface_units):
        if not any(getattr(item, field) is not None for field in fields):
            continue
        row = _base(context, item, "sdwan-interface-binding")
        row.update({"Interface": item.name, "Parent Interface": getattr(item, "parent", None), "SD-WAN Enabled": item.sdwan_enabled,
                    "IPv6 Enabled": item.ipv6_sdwan_enabled, "Interface Profile": item.sdwan_interface_profile, "Upstream NAT": item.upstream_nat})
        yield row
    return

def _interface_rows(context: _PANExcelContext) -> Iterator[dict[str, Any]]:
    from ...relationships.topology import pan_topology_object_id

    topology = {item.topology_id: item for item in context.analysis.relationships.interface_topology if item.object_family == "interface"}
    relationships_by_id: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for edge in context.analysis.relationships.topology_relationships:
        payload = {"relation_type": edge.relation_type, "status": edge.status, "source_id": edge.source_id,
                   "source_name": edge.source_name, "source_scope": edge.source_scope,
                   "target_id": edge.target_id, "target_name": edge.target_name, "target_scope": edge.target_scope,
                   "source_field": edge.field, "reason": edge.reason}
        relationships_by_id[edge.source_id].append(payload)
        if edge.target_id:
            relationships_by_id[edge.target_id].append(payload)
    units_by_parent = defaultdict(list)
    parents = {(_scope_key(item.scope), item.name) for item in context.config.network.interfaces}
    for unit in context.config.network.interface_units:
        units_by_parent[(_scope_key(unit.scope), unit.parent)].append(unit)
    for item in context.config.network.interfaces:
        view = topology.get(pan_topology_object_id("interface", item))
        row = _base(context, item, "interface")
        row.update({"Device": item.scope.device_name if item.scope else None,
                    "Device Serial": item.scope.device_serial if item.scope else None,
                    "Device Group": item.scope.device_group if item.scope else None,
                    "Template Stack": item.scope.template_stack if item.scope else None})
        row.update({"Kind": view.kind if view else item.interface_family, "Aggregate Interface": view.aggregate if view else item.aggregate_group,
                    "Topology Path": _text(view.path if view else (item.name,)), "Physical Interfaces": _text(view.physical_interfaces if view else ()),
                    "Attached Tunnels": _text(view.attached_tunnels if view else ()),
                    "Layer": _text(item.mode), "IPv4 Addresses": _text(item.ipv4_addresses),
                    "IPv6 Addresses": _text(address.address for address in item.ipv6_addresses or ()), "Imported VSYS": _text(view.imported_vsys if view else ()),
                    "Zone": _text(view.zones if view else ()), "Virtual Router": _text(view.virtual_routers if view else ()),
                    "Topology Issues": _text(view.issues if view else ()), "Description": item.comment,
                    "Topology ID": view.topology_id if view else None,
                    "Topology Parent ID": view.topology_parent_id if view else None,
                    "Topology Child Count": view.topology_child_count if view else None,
                    "Topology Depth": view.topology_depth if view else None,
                    "Topology Relationships": json.dumps(relationships_by_id.get(view.topology_id, ()), sort_keys=True, separators=(",", ":")) if view else None,
                    "SD-WAN Enabled": item.sdwan_enabled, "IPv6 SD-WAN Enabled": item.ipv6_sdwan_enabled,
                    "SD-WAN Interface Profile": item.sdwan_interface_profile, "Upstream NAT": item.upstream_nat, "NetFlow Profile": item.netflow_profile,
                    "NDP Proxy Enabled": item.ndp_proxy_enabled, "LLDP Enabled": item.lldp_enable, "Upstream NAT Static IP": item.upstream_nat_static_ip})
        row.update(_interface_feature_columns(item))
        yield row
        for unit in units_by_parent.get((_scope_key(item.scope), item.name), ()):
            if unit.parent == item.name:
                unit_view = topology.get(pan_topology_object_id("interface", unit))
                unit_row = _base(context, unit, "interface")
                unit_row.update({"Device": unit.scope.device_name if unit.scope else None,
                                 "Device Serial": unit.scope.device_serial if unit.scope else None,
                                 "Device Group": unit.scope.device_group if unit.scope else None,
                                 "Template Stack": unit.scope.template_stack if unit.scope else None})
                unit_row.update({"Kind": unit_view.kind if unit_view else unit.interface_family or item.interface_family, "Parent Interface": unit.parent,
                                 "Aggregate Interface": unit_view.aggregate if unit_view else None, "Topology Path": _text(unit_view.path if unit_view else (unit.name,)),
                                 "Physical Interfaces": _text(unit_view.physical_interfaces if unit_view else ()), "Attached Tunnels": _text(unit_view.attached_tunnels if unit_view else ()), "Layer": _text(item.mode),
                                 "IPv4 Addresses": _text(unit.ipv4_addresses), "IPv6 Addresses": _text(address.address for address in unit.ipv6_addresses or ()),
                                 "Imported VSYS": _text(unit_view.imported_vsys if unit_view else ()), "Zone": _text(unit_view.zones if unit_view else ()),
                                 "Virtual Router": _text(unit_view.virtual_routers if unit_view else ()), "Topology Issues": _text(unit_view.issues if unit_view else ())})
                unit_row.update({"Topology ID": unit_view.topology_id if unit_view else None,
                                 "Topology Parent ID": unit_view.topology_parent_id if unit_view else None,
                                 "Topology Child Count": unit_view.topology_child_count if unit_view else None,
                                 "Topology Depth": unit_view.topology_depth if unit_view else None,
                                 "Topology Relationships": json.dumps(relationships_by_id.get(unit_view.topology_id, ()), sort_keys=True, separators=(",", ":")) if unit_view else None})
                unit_row.update({"SD-WAN Enabled": unit.sdwan_enabled, "IPv6 SD-WAN Enabled": unit.ipv6_sdwan_enabled,
                                 "SD-WAN Interface Profile": unit.sdwan_interface_profile, "Upstream NAT": unit.upstream_nat, "NetFlow Profile": unit.netflow_profile,
                                 "NDP Proxy Enabled": unit.ndp_proxy_enabled, "LLDP Enabled": unit.lldp_enable, "Upstream NAT Static IP": unit.upstream_nat_static_ip})
                unit_row.update(_interface_feature_columns(unit))
                yield unit_row
    for unit in context.config.network.interface_units:
        if unit.parent and (_scope_key(unit.scope), unit.parent) in parents:
            continue
        unit_view = topology.get(pan_topology_object_id("interface", unit))
        row = _base(context, unit, "interface")
        row.update({"Device": unit.scope.device_name if unit.scope else None,
                    "Device Serial": unit.scope.device_serial if unit.scope else None,
                    "Device Group": unit.scope.device_group if unit.scope else None,
                    "Template Stack": unit.scope.template_stack if unit.scope else None})
        row.update({"Kind": unit_view.kind if unit_view else unit.interface_family, "Parent Interface": unit.parent,
                    "Aggregate Interface": unit_view.aggregate if unit_view else None, "Topology Path": _text(unit_view.path if unit_view else (unit.name,)),
                    "Physical Interfaces": _text(unit_view.physical_interfaces if unit_view else ()), "Attached Tunnels": _text(unit_view.attached_tunnels if unit_view else ()), "IPv4 Addresses": _text(unit.ipv4_addresses),
                    "IPv6 Addresses": _text(address.address for address in unit.ipv6_addresses or ()),
                    "Imported VSYS": _text(unit_view.imported_vsys if unit_view else ()), "Zone": _text(unit_view.zones if unit_view else ()),
                    "Virtual Router": _text(unit_view.virtual_routers if unit_view else ()), "Topology Issues": _text(unit_view.issues if unit_view else ())})
        row.update({"Topology ID": unit_view.topology_id if unit_view else None,
                    "Topology Parent ID": unit_view.topology_parent_id if unit_view else None,
                    "Topology Child Count": unit_view.topology_child_count if unit_view else None,
                    "Topology Depth": unit_view.topology_depth if unit_view else None,
                    "Topology Relationships": json.dumps(relationships_by_id.get(unit_view.topology_id, ()), sort_keys=True, separators=(",", ":")) if unit_view else None})
        row.update({"SD-WAN Enabled": unit.sdwan_enabled, "IPv6 SD-WAN Enabled": unit.ipv6_sdwan_enabled,
                    "SD-WAN Interface Profile": unit.sdwan_interface_profile, "Upstream NAT": unit.upstream_nat, "NetFlow Profile": unit.netflow_profile,
                    "NDP Proxy Enabled": unit.ndp_proxy_enabled, "LLDP Enabled": unit.lldp_enable, "Upstream NAT Static IP": unit.upstream_nat_static_ip})
        row.update(_interface_feature_columns(unit))
        yield row
    return


def _interface_feature_columns(item) -> dict[str, Any]:
    lacp = getattr(item, "lacp", None)
    return {"IPv6 Router Advertisement Enabled": item.ipv6_router_advertisement_enable,
            "LACP": _text(lacp.model_dump(exclude_none=True)) if lacp is not None else None}

def _topology_relationship_rows(context: _PANExcelContext) -> Iterator[dict[str, Any]]:
    for edge in context.analysis.relationships.topology_relationships:
        yield {"Relationship Type": edge.relation_type, "Status": edge.status,
               "Source Kind": edge.source_kind, "Source Name": edge.source_name,
               "Source ID": edge.source_id, "Source Scope": edge.source_scope,
               "Source Path": edge.source_path, "Source Field": edge.field,
               "Target Kind": edge.target_kind, "Target Name": edge.target_name,
               "Target ID": edge.target_id, "Target Scope": edge.target_scope,
               "Target Path": edge.target_path, "Reason": edge.reason}

def _route_rows(context: _PANExcelContext, logical: bool) -> Iterator[dict[str, Any]]:
    for router in context.config.routing.logical_routers if logical else context.config.routing.virtual_routers:
        groups = ((vrf.name, vrf.static_routes or ()) for vrf in router.vrfs or ()) if logical else ((None, router.static_routes or ()),)
        for vrf, routes in groups:
            for item in routes:
                row = _base(context, item, "route")
                row["Reference Evidence"] = _reference_evidence(context, item, "static-route")
                row.update({"Logical Router" if logical else "Virtual Router": router.name, "VRF": vrf, "Route Name": item.name,
                            "Source Order": item.source_order, "Address Family": item.address_family, "Destination": item.destination,
                            "Next Hop Type": item.nexthop_type, "Next Hop": item.nexthop_ip_address or item.nexthop, "Interface": item.interface,
                            "Admin Distance": item.admin_distance, "Metric": item.metric, "Route Table": item.route_table, "BFD Profile": item.bfd_profile,
                            "Path Monitor Enabled": item.path_monitor.enabled if item.path_monitor else None,
                            "Path Monitor Failure Condition": item.path_monitor.failure_condition if item.path_monitor else None,
                            "Path Monitor Hold Time": item.path_monitor.hold_time if item.path_monitor else None})
                yield row

def _route_path_monitor_rows(context: _PANExcelContext) -> Iterator[dict[str, Any]]:
    for logical, routers in ((False, context.config.routing.virtual_routers), (True, context.config.routing.logical_routers)):
        for router in routers:
            groups = ((vrf.name, vrf.static_routes or ()) for vrf in router.vrfs or ()) if logical else ((None, router.static_routes or ()),)
            for vrf, routes in groups:
                for route in routes:
                    for target in route.path_monitor.targets or () if route.path_monitor else ():
                        row = _base(context, route, "route")
                        row.update({"Router Type": "logical-router" if logical else "virtual-router", "Router": router.name,
                                    "VRF": vrf, "Route Name": route.name, "Monitor Name": target.name,
                                    "Enabled": target.enabled, "Source": target.source, "Destination": target.destination,
                                    "Destination FQDN": target.destination_fqdn, "Interval": target.interval, "Count": target.count,
                                    "Scope Type": route.scope.kind if route.scope else None, "Scope Name": route.scope.name if route.scope else None,
                                    "Additional Settings": _text(target.raw_extra)})
                        yield row
