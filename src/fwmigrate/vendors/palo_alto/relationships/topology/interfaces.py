"""PAN-OS interface hierarchy, VLAN, virtual-wire, and HA topology construction."""

from __future__ import annotations

from collections import defaultdict
import json

from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
from fwmigrate.vendors.palo_alto.model.network.interface import PANInterface, PANInterfaceUnit
from ...identity import source_identity
from ..models import scope_identity_label
from ..scopes import scope_device_identity
from .models import (
    PANInterfaceTopologyEntry,
    PANTopologyRelationship,
    make_reference_edge,
    pan_topology_object_id,
)


def _interface_kind(item) -> str:
    if isinstance(item, PANInterfaceUnit):
        return (
            "subinterface"
            if item.parent
            else {"tunnel": "tunnel", "vlan": "vlan"}.get(item.interface_family or "", "logical")
        )
    return {
        "aggregate-ethernet": "aggregate",
        "ethernet": "physical",
        "loopback": "loopback",
        "tunnel": "tunnel",
        "vlan": "vlan",
    }.get(item.interface_family or "", "logical")


def build_base_interface_topology(
    config: PANOSConfig,
) -> tuple[tuple[PANInterfaceTopologyEntry, ...], tuple[PANTopologyRelationship, ...]]:
    """Build the interface display forest and structural parent/aggregate/import edges."""
    objects = [item for item in (*config.network.interfaces, *config.network.interface_units) if item.name]
    entries_by_id: dict[str, PANInterfaceTopologyEntry] = {}
    objects_by_id: dict[str, object] = {}
    by_scope_name: dict[tuple[str, str], list[object]] = defaultdict(list)
    issues_by_id: dict[str, list[str]] = defaultdict(list)
    parent_ids: dict[str, tuple[str, str]] = {}
    aggregate_target: dict[tuple[str, str], list[object]] = defaultdict(list)
    aggregate_members: dict[str, list[str]] = defaultdict(list)
    edges: list[PANTopologyRelationship] = []

    for item in objects:
        item_id = pan_topology_object_id("interface", item)
        scope = scope_identity_label(item.scope)
        objects_by_id[item_id] = item
        by_scope_name[(scope, item.name)].append(item)
        if isinstance(item, PANInterface) and item.interface_family == "aggregate-ethernet":
            aggregate_target[(scope, item.name)].append(item)

    # Source declarations point from member Ethernet interfaces to an AE.
    for item in config.network.interfaces:
        if not item.name or not item.aggregate_group:
            continue
        source_id = pan_topology_object_id("interface", item)
        scope = scope_identity_label(item.scope)
        candidates = aggregate_target.get((scope, item.aggregate_group), ())
        status = "RESOLVED" if len(candidates) == 1 else "AMBIGUOUS" if len(candidates) > 1 else "UNRESOLVED"
        target = candidates[0] if len(candidates) == 1 else None
        target_id = pan_topology_object_id("interface", target) if target is not None else None
        if target_id:
            aggregate_members[target_id].append(source_id)
        else:
            issues_by_id[source_id].append(
                f"aggregate interface {item.aggregate_group!r} is {status.lower()} in scope {scope!r}"
            )
        edges.append(
            PANTopologyRelationship(
                source_id,
                target_id,
                "interface",
                "aggregate-interface",
                item.name,
                item.aggregate_group,
                "aggregate-membership",
                status,
                scope,
                scope_identity_label(target.scope) if target else None,
                item.source_path,
                target.source_path if target else None,
                "aggregate_group",
                "one same-scope aggregate definition"
                if target
                else "aggregate reference must resolve uniquely in the same scope",
            )
        )

    # Resolve declared subinterface parents and choose a single tree parent.
    for item in objects:
        item_id = pan_topology_object_id("interface", item)
        scope = scope_identity_label(item.scope)
        structural_name = getattr(item, "parent", None)
        if structural_name:
            candidates = by_scope_name.get((scope, structural_name), ())
            parent = candidates[0] if len(candidates) == 1 else None
            status = "RESOLVED" if parent else "AMBIGUOUS" if len(candidates) > 1 else "UNRESOLVED"
            if parent:
                parent_ids[item_id] = (pan_topology_object_id("interface", parent), "structural-parent")
            else:
                issues_by_id[item_id].append(
                    f"structural parent {structural_name!r} is {status.lower()} in scope {scope!r}"
                )
            edges.append(
                PANTopologyRelationship(
                    item_id,
                    pan_topology_object_id("interface", parent) if parent else None,
                    "interface",
                    "interface",
                    item.name,
                    structural_name,
                    "structural-parent",
                    status,
                    scope,
                    scope_identity_label(parent.scope) if parent else None,
                    item.source_path,
                    parent.source_path if parent else None,
                    "parent",
                    "unique same-scope parent"
                    if parent
                    else "parent reference must resolve uniquely in the same scope",
                )
            )
        elif isinstance(item, PANInterface) and item.aggregate_group:
            candidates = aggregate_target.get((scope, item.aggregate_group), ())
            if len(candidates) == 1:
                parent_ids[item_id] = (pan_topology_object_id("interface", candidates[0]), "aggregate-membership")

    # Report duplicate scope/name definitions.
    for (scope, name), candidates in by_scope_name.items():
        if len(candidates) > 1:
            for item in candidates:
                issues_by_id[pan_topology_object_id("interface", item)].append(
                    f"interface name {name!r} is ambiguous in scope {scope!r}"
                )

    # Detect cycles in display parent selection while keeping source edges.
    cycle_edges: set[tuple[str, str]] = set()
    for node_id in tuple(parent_ids):
        cursor = node_id
        visited: set[str] = set()
        chain: list[str] = []
        while cursor in parent_ids:
            if cursor in visited:
                cycle_start = chain.index(cursor) if cursor in chain else 0
                for cycle_id in chain[cycle_start:]:
                    issues_by_id[cycle_id].append("interface topology cycle detected; display parent omitted")
                    _cycle_parent, cycle_relation = parent_ids[cycle_id]
                    cycle_edges.add((cycle_id, cycle_relation))
                    parent_ids.pop(cycle_id, None)
                break
            visited.add(cursor)
            chain.append(cursor)
            cursor = parent_ids[cursor][0]
    if cycle_edges:
        edges = [
            PANTopologyRelationship(
                edge.source_id,
                edge.target_id,
                edge.source_kind,
                edge.target_kind,
                edge.source_name,
                edge.target_name,
                edge.relation_type,
                "CYCLE",
                edge.source_scope,
                edge.target_scope,
                edge.source_path,
                edge.target_path,
                edge.field,
                "display-parent cycle; source relationship retained",
            )
            if (edge.source_id, edge.relation_type) in cycle_edges
            else edge
            for edge in edges
        ]

    def physical_ports(item_id: str, active: frozenset[str] = frozenset()) -> tuple[str, ...]:
        if item_id in active:
            return ()
        item = objects_by_id[item_id]
        kind = _interface_kind(item)
        if kind == "physical":
            return (item.name,)
        if kind == "aggregate":
            result: list[str] = []
            for member_id in aggregate_members.get(item_id, ()):
                member = objects_by_id[member_id]
                if _interface_kind(member) != "physical":
                    issues_by_id[item_id].append(
                        f"aggregate member {member.name!r} is not a physical Ethernet interface"
                    )
                    continue
                result.extend(physical_ports(member_id, active | {item_id}))
            return tuple(dict.fromkeys(result))
        if kind == "subinterface" and item_id in parent_ids:
            return physical_ports(parent_ids[item_id][0], active | {item_id})
        return ()

    imports_by_device_interface: dict[tuple[str | None, str], list[object]] = defaultdict(list)
    for imported in config.network.interface_imports:
        for name in imported.interfaces or ():
            imports_by_device_interface[(scope_device_identity(imported.scope), name)].append(imported)
    zones_by_device_interface: dict[tuple[str | None, str], list[object]] = defaultdict(list)
    for zone in config.network.zones:
        for name in zone.members or ():
            zones_by_device_interface[(scope_device_identity(zone.scope), name)].append(zone)
    routers_by_device_interface: dict[tuple[str | None, str], list[object]] = defaultdict(list)
    for router in config.routing.virtual_routers:
        for name in router.interfaces or ():
            routers_by_device_interface[(scope_device_identity(router.scope), name)].append(router)

    for item in objects:
        item_id = pan_topology_object_id("interface", item)
        scope = scope_identity_label(item.scope)
        device = scope_device_identity(item.scope)
        imports = imports_by_device_interface.get((device, item.name), ())
        imported_vsys = tuple(
            dict.fromkeys(entry.scope.vsys for entry in imports if entry.scope and entry.scope.vsys)
        )
        router_imports = [
            entry
            for entry in config.network.interface_imports
            if entry.scope
            and scope_device_identity(entry.scope) == device
            and entry.scope.vsys in imported_vsys
            and entry.virtual_routers is not None
        ]
        imported_routers = {name for entry in router_imports for name in entry.virtual_routers or ()}
        zone_candidates = zones_by_device_interface.get((device, item.name), ())
        zones = tuple(
            dict.fromkeys(
                zone.name for zone in zone_candidates if zone.name and zone.scope and zone.scope.vsys in imported_vsys
            )
        )
        if any(zone.scope and zone.scope.vsys not in imported_vsys for zone in zone_candidates):
            issues_by_id[item_id].append("zone member is not imported into this VSYS")
        router_candidates = routers_by_device_interface.get((device, item.name), ())
        virtual_routers = tuple(
            dict.fromkeys(
                router.name
                for router in router_candidates
                if router.name and (router.name in imported_routers or scope_identity_label(router.scope) == scope)
            )
        )
        if imported_vsys and router_candidates and router_imports and not any(
            router.name in imported_routers for router in router_candidates
        ):
            issues_by_id[item_id].append("virtual-router member is not imported into this VSYS")

        parent_id, parent_relation = parent_ids.get(item_id, (None, None))
        item_parent = objects_by_id[parent_id] if parent_id else None
        path = [item.name]
        cursor = parent_id
        seen: set[str] = set()
        while cursor and cursor in objects_by_id and cursor not in seen:
            seen.add(cursor)
            path.append(objects_by_id[cursor].name)
            cursor = parent_ids.get(cursor, (None, None))[0]

        declared_aggregate = getattr(item, "aggregate_group", None)
        resolved_aggregate = None
        if declared_aggregate and len(aggregate_target.get((scope, declared_aggregate), ())) == 1:
            resolved_aggregate = declared_aggregate
        if not isinstance(item, PANInterfaceUnit):
            owners = [
                objects_by_id[owner_id]
                for owner_id, members in aggregate_members.items()
                if item_id in members
            ]
            if len(owners) == 1:
                resolved_aggregate = owners[0].name
            elif len(owners) > 1:
                issues_by_id[item_id].append("interface belongs to multiple aggregate interfaces")

        ipv4 = tuple(getattr(item, "ipv4_addresses", None) or ())
        ipv6 = tuple(address.address for address in getattr(item, "ipv6_addresses", None) or () if address.address)
        members = tuple(objects_by_id[member].name for member in aggregate_members.get(item_id, ()))
        child_units = tuple(
            unit.name
            for unit in config.network.interface_units
            if unit.name and unit.parent == item.name and scope_identity_label(unit.scope) == scope
        )
        entries_by_id[item_id] = PANInterfaceTopologyEntry(
            interface=item.name,
            scope=scope,
            units=child_units,
            imported_vsys=imported_vsys,
            zones=zones,
            virtual_routers=virtual_routers,
            issues=tuple(dict.fromkeys(issues_by_id[item_id])),
            kind=_interface_kind(item),
            parent=getattr(item_parent, "name", None),
            path=tuple(path),
            aggregate=resolved_aggregate,
            physical_interfaces=physical_ports(item_id),
            attached_tunnels=(),
            ipv4_addresses=ipv4,
            ipv6_addresses=ipv6,
            link_state=getattr(item, "link_state", None),
            parent_link_state=getattr(item_parent, "link_state", None) if item_parent else None,
            management_profile=getattr(item, "management_profile", None),
            topology_id=item_id,
            topology_parent_id=parent_id,
            parent_relation=parent_relation,
            declared_aggregate=declared_aggregate,
            aggregate_members=members,
            source_path=item.source_path,
            source_identity=source_identity(item),
        )

    # Preserve missing imported interfaces as explicit placeholder evidence.
    known_devices = {(scope_device_identity(item.scope), item.name) for item in objects}
    for imported in config.network.interface_imports:
        for name in imported.interfaces or ():
            key = (scope_device_identity(imported.scope), name)
            if key in known_devices:
                continue
            placeholder_scope = scope_identity_label(imported.scope)
            placeholder_id = "panos:" + json.dumps(
                ["interface-placeholder", placeholder_scope, imported.source_path, name, imported.source_order],
                ensure_ascii=False,
                separators=(",", ":"),
            )
            entries_by_id[placeholder_id] = PANInterfaceTopologyEntry(
                interface=name,
                scope=placeholder_scope,
                imported_vsys=(imported.scope.vsys,) if imported.scope and imported.scope.vsys else (),
                issues=("import of missing interface",),
                kind="missing-interface",
                topology_id=placeholder_id,
                source_path=imported.source_path,
                object_family="interface-placeholder",
            )
            edges.append(
                PANTopologyRelationship(
                    pan_topology_object_id("interface-import", imported),
                    placeholder_id,
                    "interface-import",
                    "interface-placeholder",
                    name,
                    name,
                    "interface-import",
                    "UNRESOLVED",
                    placeholder_scope,
                    placeholder_scope,
                    imported.source_path,
                    None,
                    "interfaces",
                    "imported interface is absent from the available device configuration",
                )
            )

    children: dict[str, int] = defaultdict(int)
    depth_by_id: dict[str, int] = {}
    for entry in entries_by_id.values():
        if entry.topology_parent_id:
            children[entry.topology_parent_id] += 1
    for item_id in entries_by_id:
        depth = 0
        cursor = entries_by_id[item_id].topology_parent_id
        visited: set[str] = {item_id}
        while cursor and cursor in entries_by_id and cursor not in visited:
            visited.add(cursor)
            depth += 1
            cursor = entries_by_id[cursor].topology_parent_id
        depth_by_id[item_id] = depth
    finalized = tuple(
        entry.__class__(
            **{
                **{field: getattr(entry, field) for field in entry.__dataclass_fields__},
                "topology_child_count": children.get(item_id, 0),
                "topology_depth": depth_by_id[item_id],
            }
        )
        for item_id, entry in entries_by_id.items()
    )
    return finalized, tuple(edges)


def collect_interface_domain_edges(
    config: PANOSConfig,
    candidates,
    edges: list[PANTopologyRelationship],
) -> None:
    """Append VLAN, virtual-wire, interface-import, and dedicated HA port edges."""
    for vlan in config.network.vlans:
        for name in vlan.interfaces or ():
            edges.append(
                make_reference_edge(vlan, "vlan", name, "interfaces", "vlan-interface-member", "interface", candidates("interface", name, vlan))
            )
        if vlan.virtual_interface:
            edges.append(
                make_reference_edge(
                    vlan, "vlan", vlan.virtual_interface, "virtual_interface", "vlan-layer3-interface", "interface", candidates("interface", vlan.virtual_interface, vlan)
                )
            )
    for virtual_wire in config.network.virtual_wires:
        for field, name in (("interface1", virtual_wire.interface1), ("interface2", virtual_wire.interface2)):
            if name:
                edges.append(
                    make_reference_edge(
                        virtual_wire, "virtual-wire", name, field, "virtual-wire-endpoint", "interface", candidates("interface", name, virtual_wire)
                    )
                )
    for imported in config.network.interface_imports:
        for name in imported.interfaces or ():
            edges.append(
                make_reference_edge(
                    imported, "interface-import", name, "interfaces", "vsys-interface-import", "interface", candidates("interface", name, imported)
                )
            )
    for ha in config.system.ha_configs:
        ha_interfaces = ha.interface if isinstance(ha.interface, dict) else {}
        for field in ("ha1", "ha1-backup", "ha2", "ha2-backup", "ha3", "ha3-backup"):
            assignment = ha_interfaces.get(field)
            port = assignment.get("port") if isinstance(assignment, dict) else None
            if not isinstance(port, str) or not port:
                continue
            edges.append(
                PANTopologyRelationship(
                    pan_topology_object_id("ha-config", ha),
                    None,
                    "ha-config",
                    "dedicated-ha-port",
                    ha.name or "high-availability",
                    port,
                    "ha-interface-assignment",
                    "SOURCE_ONLY",
                    scope_identity_label(ha.scope),
                    None,
                    ha.source_path,
                    None,
                    f"interface.{field}.port",
                    "configured dedicated HA port identifier; physical wiring and operational state are not represented",
                )
            )


__all__ = ["build_base_interface_topology", "collect_interface_domain_edges"]
