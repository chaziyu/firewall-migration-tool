from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
import json
from typing import Literal

from ..identity import source_identity
from ..model.interface import PANInterface, PANInterfaceUnit
from ..model.source import PANOSConfig
from ..source_model import PANScope, pan_scope_identity


@dataclass(frozen=True, slots=True)
class PANRelationshipIssue:
    category: str
    message: str
    source_name: str | None = None
    source_scope: PANScope | None = None
    related_scope: PANScope | None = None
    field: str | None = None


@dataclass(frozen=True, slots=True)
class PANTopologyRelationship:
    """A configured relationship, independent of the chosen display tree."""

    source_id: str
    target_id: str | None
    source_kind: str
    target_kind: str
    source_name: str
    target_name: str
    relation_type: str
    status: Literal["RESOLVED", "UNRESOLVED", "AMBIGUOUS", "SOURCE_ONLY", "CYCLE", "UNSUPPORTED"]
    source_scope: str
    target_scope: str | None
    source_path: str
    target_path: str | None
    field: str
    reason: str = ""


@dataclass(frozen=True, slots=True)
class PANInterfaceTopologyEntry:
    interface: str
    scope: str
    units: tuple[str, ...] = ()
    imported_vsys: tuple[str, ...] = ()
    zones: tuple[str, ...] = ()
    virtual_routers: tuple[str, ...] = ()
    issues: tuple[str, ...] = ()
    kind: str = "logical"
    parent: str | None = None
    path: tuple[str, ...] = ()
    aggregate: str | None = None
    physical_interfaces: tuple[str, ...] = ()
    attached_tunnels: tuple[str, ...] = ()
    ipv4_addresses: tuple[str, ...] = ()
    ipv6_addresses: tuple[str, ...] = ()
    link_state: str | None = None
    parent_link_state: str | None = None
    management_profile: str | None = None
    topology_id: str = ""
    topology_parent_id: str | None = None
    topology_child_count: int = 0
    topology_depth: int = 0
    parent_relation: str | None = None
    declared_aggregate: str | None = None
    aggregate_members: tuple[str, ...] = ()
    source_path: str = ""
    source_identity: tuple = ()
    object_family: str = "interface"


def _kind(item) -> str:
    if isinstance(item, PANInterfaceUnit):
        return "subinterface" if item.parent else {"tunnel": "tunnel", "vlan": "vlan"}.get(item.interface_family or "", "logical")
    return {"aggregate-ethernet": "aggregate", "ethernet": "physical", "loopback": "loopback", "tunnel": "tunnel", "vlan": "vlan"}.get(item.interface_family or "", "logical")


def _device_identity(scope: PANScope | None) -> str | None:
    if scope is None:
        return None
    provenance = scope.template_provenance or {}
    return scope.device_serial or scope.device_name or provenance.get("managed_device_serial") or provenance.get("managed_device")


def _object_id(family: str, item) -> str:
    return "panos:" + json.dumps([family, *source_identity(item)], ensure_ascii=False, separators=(",", ":"))


def pan_topology_object_id(family: str, item) -> str:
    return _object_id(family, item)


def _scope(item) -> str:
    scope = getattr(item, "scope", None)
    return pan_scope_identity(scope) if scope is not None else "<unscoped>"


def _base_interfaces(config: PANOSConfig) -> tuple[tuple[PANInterfaceTopologyEntry, ...], tuple[PANTopologyRelationship, ...]]:
    objects = [item for item in (*config.interfaces, *config.interface_units) if item.name]
    entries_by_id: dict[str, PANInterfaceTopologyEntry] = {}
    objects_by_id: dict[str, object] = {}
    by_scope_name: dict[tuple[str, str], list[object]] = defaultdict(list)
    issues_by_id: dict[str, list[str]] = defaultdict(list)
    parent_ids: dict[str, tuple[str, str]] = {}
    aggregate_target: dict[tuple[str, str], list[object]] = defaultdict(list)
    aggregate_members: dict[str, list[str]] = defaultdict(list)
    edges: list[PANTopologyRelationship] = []

    for item in objects:
        item_id = _object_id("interface", item)
        objects_by_id[item_id] = item
        by_scope_name[(_scope(item), item.name)].append(item)
        if isinstance(item, PANInterface) and item.interface_family == "aggregate-ethernet":
            aggregate_target[(_scope(item), item.name)].append(item)

    # Source declarations point from member Ethernet interfaces to an AE.
    for item in config.interfaces:
        if not item.name or not item.aggregate_group:
            continue
        source_id = _object_id("interface", item)
        key = (_scope(item), item.aggregate_group)
        candidates = aggregate_target.get(key, ())
        status = "RESOLVED" if len(candidates) == 1 else "AMBIGUOUS" if len(candidates) > 1 else "UNRESOLVED"
        target = candidates[0] if len(candidates) == 1 else None
        target_id = _object_id("interface", target) if target is not None else None
        if target_id:
            aggregate_members[target_id].append(source_id)
        else:
            issues_by_id[source_id].append(
                f"aggregate interface {item.aggregate_group!r} is {status.lower()} in scope {_scope(item)!r}"
            )
        edges.append(PANTopologyRelationship(
            source_id, target_id, "interface", "aggregate-interface", item.name, item.aggregate_group,
            "aggregate-membership", status, _scope(item), _scope(target) if target else None,
            item.source_path, target.source_path if target else None, "aggregate_group",
            "one same-scope aggregate definition" if target else "aggregate reference must resolve uniquely in the same scope",
        ))

    # Resolve declared subinterface parents and choose a single tree parent.
    for item in objects:
        item_id = _object_id("interface", item)
        structural_name = getattr(item, "parent", None)
        if structural_name:
            candidates = by_scope_name.get((_scope(item), structural_name), ())
            parent = candidates[0] if len(candidates) == 1 else None
            status = "RESOLVED" if parent else "AMBIGUOUS" if len(candidates) > 1 else "UNRESOLVED"
            if parent:
                parent_ids[item_id] = (_object_id("interface", parent), "structural-parent")
            else:
                issues_by_id[item_id].append(f"structural parent {structural_name!r} is {status.lower()} in scope {_scope(item)!r}")
            edges.append(PANTopologyRelationship(
                item_id, _object_id("interface", parent) if parent else None, "interface", "interface",
                item.name, structural_name, "structural-parent", status, _scope(item), _scope(parent) if parent else None,
                item.source_path, parent.source_path if parent else None, "parent",
                "unique same-scope parent" if parent else "parent reference must resolve uniquely in the same scope",
            ))
        elif isinstance(item, PANInterface) and item.aggregate_group:
            candidates = aggregate_target.get((_scope(item), item.aggregate_group), ())
            if len(candidates) == 1:
                parent_ids[item_id] = (_object_id("interface", candidates[0]), "aggregate-membership")

    # Report duplicate source identities and duplicate scope/name definitions.
    for (scope, name), candidates in by_scope_name.items():
        if len(candidates) > 1:
            for item in candidates:
                issues_by_id[_object_id("interface", item)].append(
                    f"interface name {name!r} is ambiguous in scope {scope!r}"
                )

    # Detect cycles in display parent selection. Keep their source edges and findings,
    # but remove cyclic edges from the tree so clients always receive a forest.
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
                    cycle_parent, cycle_relation = parent_ids[cycle_id]
                    cycle_edges.add((cycle_id, cycle_relation))
                    parent_ids.pop(cycle_id, None)
                break
            visited.add(cursor)
            chain.append(cursor)
            cursor = parent_ids[cursor][0]
    if cycle_edges:
        edges = [
            PANTopologyRelationship(
                edge.source_id, edge.target_id, edge.source_kind, edge.target_kind, edge.source_name,
                edge.target_name, edge.relation_type, "CYCLE", edge.source_scope, edge.target_scope,
                edge.source_path, edge.target_path, edge.field, "display-parent cycle; source relationship retained",
            ) if (edge.source_id, edge.relation_type) in cycle_edges else edge
            for edge in edges
        ]

    # Physical backing is intentionally independent from aggregate membership.
    def physical_ports(item_id: str, active: frozenset[str] = frozenset()) -> tuple[str, ...]:
        if item_id in active:
            return ()
        item = objects_by_id[item_id]
        kind = _kind(item)
        if kind == "physical":
            return (item.name,)
        if kind == "aggregate":
            result: list[str] = []
            for member_id in aggregate_members.get(item_id, ()):
                member = objects_by_id[member_id]
                if _kind(member) != "physical":
                    issues_by_id[item_id].append(f"aggregate member {member.name!r} is not a physical Ethernet interface")
                    continue
                result.extend(physical_ports(member_id, active | {item_id}))
            return tuple(dict.fromkeys(result))
        if kind == "subinterface" and item_id in parent_ids:
            parent_id = parent_ids[item_id][0]
            return physical_ports(parent_id, active | {item_id})
        return ()

    # Build scoped imports, zones, and router maps once rather than scanning every
    # source collection for each interface.
    imports_by_device_interface: dict[tuple[str | None, str], list[object]] = defaultdict(list)
    for imported in config.interface_imports:
        for name in imported.interfaces or ():
            imports_by_device_interface[(_device_identity(imported.scope), name)].append(imported)
    zones_by_device_interface: dict[tuple[str | None, str], list[object]] = defaultdict(list)
    for zone in config.zones:
        for name in zone.members or ():
            zones_by_device_interface[(_device_identity(zone.scope), name)].append(zone)
    routers_by_device_interface: dict[tuple[str | None, str], list[object]] = defaultdict(list)
    for router in config.virtual_routers:
        for name in router.interfaces or ():
            routers_by_device_interface[(_device_identity(router.scope), name)].append(router)

    for item in objects:
        item_id = _object_id("interface", item)
        device = _device_identity(item.scope)
        imports = imports_by_device_interface.get((device, item.name), ())
        imported_vsys = tuple(dict.fromkeys(
            entry.scope.vsys for entry in imports if entry.scope and entry.scope.vsys
        ))
        router_imports = [entry for entry in config.interface_imports
                          if entry.scope and _device_identity(entry.scope) == device
                          and entry.scope.vsys in imported_vsys and entry.virtual_routers is not None]
        imported_routers = {name for entry in router_imports for name in entry.virtual_routers or ()}
        zone_candidates = zones_by_device_interface.get((device, item.name), ())
        zones = tuple(dict.fromkeys(
            zone.name for zone in zone_candidates if zone.name and zone.scope and zone.scope.vsys in imported_vsys
        ))
        if any(zone.scope and zone.scope.vsys not in imported_vsys for zone in zone_candidates):
            issues_by_id[item_id].append("zone member is not imported into this VSYS")
        router_candidates = routers_by_device_interface.get((device, item.name), ())
        virtual_routers = tuple(dict.fromkeys(
            router.name for router in router_candidates if router.name and
            (router.name in imported_routers or _scope(router) == _scope(item))
        ))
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
            ancestor = objects_by_id[cursor]
            path.append(ancestor.name)
            cursor = parent_ids.get(cursor, (None, None))[0]

        declared_aggregate = getattr(item, "aggregate_group", None)
        resolved_aggregate = None
        if declared_aggregate and len(aggregate_target.get((_scope(item), declared_aggregate), ())) == 1:
            resolved_aggregate = declared_aggregate
        if not isinstance(item, PANInterfaceUnit):
            owners = [objects_by_id[owner_id] for owner_id, members in aggregate_members.items()
                      if item_id in members]
            if len(owners) == 1:
                resolved_aggregate = owners[0].name
            elif len(owners) > 1:
                issues_by_id[item_id].append("interface belongs to multiple aggregate interfaces")

        ipv4 = tuple(getattr(item, "ipv4_addresses", None) or ())
        ipv6 = tuple(address.address for address in getattr(item, "ipv6_addresses", None) or () if address.address)
        members = tuple(objects_by_id[member].name for member in aggregate_members.get(item_id, ()))
        child_units = tuple(unit.name for unit in config.interface_units
                            if unit.name and unit.parent == item.name and _scope(unit) == _scope(item))
        entry = PANInterfaceTopologyEntry(
            interface=item.name, scope=_scope(item), units=child_units, imported_vsys=imported_vsys,
            zones=zones, virtual_routers=virtual_routers, issues=tuple(dict.fromkeys(issues_by_id[item_id])),
            kind=_kind(item), parent=getattr(item_parent, "name", None), path=tuple(path),
            aggregate=resolved_aggregate, physical_interfaces=physical_ports(item_id),
            attached_tunnels=(), ipv4_addresses=ipv4, ipv6_addresses=ipv6,
            link_state=getattr(item, "link_state", None),
            parent_link_state=getattr(item_parent, "link_state", None) if item_parent else None,
            management_profile=getattr(item, "management_profile", None), topology_id=item_id,
            topology_parent_id=parent_id, parent_relation=parent_relation,
            declared_aggregate=declared_aggregate, aggregate_members=members,
            source_path=item.source_path, source_identity=source_identity(item),
        )
        entries_by_id[item_id] = entry

    # Preserve missing imported interfaces as evidence placeholders. They are not
    # configuration inventory records and receive an explicit placeholder family.
    known_devices = {(_device_identity(item.scope), item.name) for item in objects}
    for imported in config.interface_imports:
        for name in imported.interfaces or ():
            key = (_device_identity(imported.scope), name)
            if key in known_devices:
                continue
            placeholder_scope = _scope(imported)
            placeholder_id = "panos:" + json.dumps(
                ["interface-placeholder", placeholder_scope, imported.source_path, name, imported.source_order],
                ensure_ascii=False, separators=(",", ":"),
            )
            entry = PANInterfaceTopologyEntry(
                interface=name, scope=placeholder_scope,
                imported_vsys=(imported.scope.vsys,) if imported.scope and imported.scope.vsys else (),
                issues=("import of missing interface",), kind="missing-interface",
                topology_id=placeholder_id, source_path=imported.source_path, object_family="interface-placeholder",
            )
            entries_by_id[placeholder_id] = entry
            edges.append(PANTopologyRelationship(
                _object_id("interface-import", imported), placeholder_id, "interface-import", "interface-placeholder",
                name, name, "interface-import", "UNRESOLVED", _scope(imported), placeholder_scope,
                imported.source_path, None, "interfaces", "imported interface is absent from the available device configuration",
            ))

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
        entry.__class__(**{
            **{field: getattr(entry, field) for field in entry.__dataclass_fields__},
            "topology_child_count": children.get(item_id, 0),
            "topology_depth": depth_by_id[item_id],
        })
        for item_id, entry in entries_by_id.items()
    )
    return finalized, tuple(edges)


def _reference_edge(source, source_family: str, target_name: str, field: str, relation: str,
                    target_family: str, candidates: tuple[object, ...]) -> PANTopologyRelationship:
    source_id = _object_id(source_family, source)
    source_scope = _scope(source)
    source_name = getattr(source, "name", None) or (target_name if source_family == "interface-import" else "")
    target = candidates[0] if len(candidates) == 1 else None
    status = "RESOLVED" if target else "AMBIGUOUS" if len(candidates) > 1 else "UNRESOLVED" if source_scope != "<unscoped>" else "SOURCE_ONLY"
    return PANTopologyRelationship(
        source_id, _object_id(target_family, target) if target else None,
        source_family, target_family, source_name, target_name, relation, status,
        source_scope, _scope(target) if target else None, source.source_path,
        getattr(target, "source_path", None) if target else None, field,
        "one visible source-scope candidate" if target else "no visible candidate" if not candidates else "multiple visible candidates",
    )


def build_topology_relationships(config: PANOSConfig, reference_index=None) -> tuple[tuple[PANInterfaceTopologyEntry, ...], tuple[PANTopologyRelationship, ...]]:
    """Build scope-aware relationships and the interface display forest."""
    interfaces, base_edges = _base_interfaces(config)
    edges = list(base_edges)
    typed_objects = {
        "interface": (*config.interfaces, *config.interface_units),
        "ike-gateway": tuple(config.ike_gateways),
        "globalprotect-gateway": tuple(config.globalprotect_gateways),
        "sdwan-interface-profile": tuple(config.sdwan_interface_profiles),
    }

    def candidates(family: str, name: str, owner) -> tuple[object, ...]:
        if reference_index is not None:
            if family == "interface":
                indexed = reference_index.interface_candidates(name, getattr(owner, "scope", None))
            else:
                indexed = reference_index.candidates(family, name, getattr(owner, "scope", None))
            source_objects = typed_objects.get(family, ())
            return tuple(source for candidate in indexed for source in source_objects
                         if source.name == candidate.name and source.source_path == candidate.source_path
                         and _scope(source) == _scope(candidate))
        if family == "interface":
            return tuple(
                item for item in (*config.interfaces, *config.interface_units)
                if item.name == name and _scope(item) == _scope(owner)
            )
        values = getattr(config, {"ike-gateway": "ike_gateways"}.get(family, ""), ())
        return tuple(item for item in values if item.name == name and _scope(item) == _scope(owner))

    for tunnel in config.ipsec_tunnels:
        for name in tunnel.ike_gateways or ():
            edges.append(_reference_edge(tunnel, "ipsec-tunnel", name, "ike_gateways", "ipsec-ike-gateway",
                                         "ike-gateway", candidates("ike-gateway", name, tunnel)))
        if tunnel.key_type == "manual" and tunnel.manual_key_interface:
            edges.append(_reference_edge(tunnel, "ipsec-tunnel", tunnel.manual_key_interface,
                                         "manual_key_interface", "ipsec-manual-local-interface", "interface",
                                         candidates("interface", tunnel.manual_key_interface, tunnel)))
        if tunnel.tunnel_interface:
            edges.append(_reference_edge(tunnel, "ipsec-tunnel", tunnel.tunnel_interface, "tunnel_interface",
                                         "ipsec-tunnel-interface", "interface",
                                         candidates("interface", tunnel.tunnel_interface, tunnel)))
    for gateway in config.ike_gateways:
        if gateway.local_interface:
            edges.append(_reference_edge(gateway, "ike-gateway", gateway.local_interface, "local_interface",
                                         "ike-local-interface", "interface",
                                         candidates("interface", gateway.local_interface, gateway)))
    for family, objects in (("globalprotect-portal", config.globalprotect_portals),
                            ("globalprotect-gateway", config.globalprotect_gateways)):
        for owner in objects:
            if owner.local_interface:
                edges.append(_reference_edge(owner, family, owner.local_interface, "local_interface",
                                             f"{family}-local-interface", "interface",
                                             candidates("interface", owner.local_interface, owner)))
    binding_counts: dict[tuple[str, str], int] = defaultdict(int)
    for binding in config.globalprotect_tunnel_bindings:
        binding_counts[(_scope(binding), binding.name or "")] += 1
    for binding in config.globalprotect_tunnel_bindings:
        gateway_candidates = candidates("globalprotect-gateway", binding.name or "", binding)
        gateway_candidates = tuple(item for item in gateway_candidates if item.name == binding.name)
        if len(gateway_candidates) == 1 and binding_counts[(_scope(binding), binding.name or "")] == 1:
            owner = gateway_candidates[0]
            target_candidates = candidates("interface", binding.tunnel_interface or "", binding)
            target = target_candidates[0] if len(target_candidates) == 1 else None
            status = "RESOLVED" if target else "AMBIGUOUS" if len(target_candidates) > 1 else "UNRESOLVED"
            edges.append(PANTopologyRelationship(
                _object_id("globalprotect-gateway", owner), _object_id("interface", target) if target else None,
                "globalprotect-gateway", "interface", owner.name or binding.name or "", binding.tunnel_interface or "",
                "globalprotect-tunnel-interface", status, _scope(owner), _scope(target) if target else None,
                binding.source_path, target.source_path if target else None, "tunnel_interface",
                "explicit network tunnel binding resolves to one interface" if target else "tunnel interface reference is missing or ambiguous",
            ))
        else:
            status = "AMBIGUOUS" if len(gateway_candidates) > 1 or binding_counts[(_scope(binding), binding.name or "")] > 1 else "UNRESOLVED"
            edges.append(PANTopologyRelationship(
                _object_id("globalprotect-gateway-tunnel-binding", binding), None,
                "globalprotect-gateway-tunnel-binding", "globalprotect-gateway", binding.name or "",
                binding.tunnel_interface or "", "globalprotect-tunnel-interface", status, _scope(binding), None,
                binding.source_path, None, "gateway", "gateway definition is missing or ambiguous in this scope",
            ))
    for vlan in config.vlans:
        for name in vlan.interfaces or ():
            edges.append(_reference_edge(vlan, "vlan", name, "interfaces", "vlan-interface-member", "interface",
                                         candidates("interface", name, vlan)))
        if vlan.virtual_interface:
            edges.append(_reference_edge(vlan, "vlan", vlan.virtual_interface, "virtual_interface",
                                         "vlan-layer3-interface", "interface",
                                         candidates("interface", vlan.virtual_interface, vlan)))
    for virtual_wire in config.virtual_wires:
        for field, name in (("interface1", virtual_wire.interface1), ("interface2", virtual_wire.interface2)):
            if name:
                edges.append(_reference_edge(virtual_wire, "virtual-wire", name, field,
                                             "virtual-wire-endpoint", "interface",
                                             candidates("interface", name, virtual_wire)))
    for gre in config.gre_tunnels:
        if gre.tunnel_interface:
            edges.append(_reference_edge(gre, "gre-tunnel", gre.tunnel_interface, "tunnel_interface",
                                         "gre-tunnel-interface", "interface",
                                         candidates("interface", gre.tunnel_interface, gre)))
        local_interface = (gre.local_address or {}).get("interface")
        if isinstance(local_interface, str) and local_interface:
            edges.append(_reference_edge(gre, "gre-tunnel", local_interface, "local_address.interface",
                                         "gre-local-interface", "interface",
                                         candidates("interface", local_interface, gre)))
    for zone in config.zones:
        for name in zone.members or ():
            edges.append(_reference_edge(zone, "zone", name, "members", "zone-interface-membership", "interface",
                                         candidates("interface", name, zone)))
    for router in config.virtual_routers:
        for name in router.interfaces or ():
            edges.append(_reference_edge(router, "virtual-router", name, "interfaces", "virtual-router-interface-membership",
                                         "interface", candidates("interface", name, router)))
    for router in config.logical_routers:
        for vrf_index, vrf in enumerate(router.vrfs or ()):
            vrf_path = f"{router.source_path}/vrf/entry[{vrf.name or ''}][{vrf_index}]"
            vrf_id = "panos:" + json.dumps(["logical-router-vrf", *source_identity(router), vrf.name, vrf_index],
                                             ensure_ascii=False, separators=(",", ":"))
            for name in vrf.interfaces or ():
                interface_candidates_for_vrf = candidates("interface", name, router)
                target = interface_candidates_for_vrf[0] if len(interface_candidates_for_vrf) == 1 else None
                status = "RESOLVED" if target else "AMBIGUOUS" if len(interface_candidates_for_vrf) > 1 else "UNRESOLVED"
                edges.append(PANTopologyRelationship(
                    vrf_id, _object_id("interface", target) if target else None, "logical-router-vrf", "interface",
                    f"{router.name or ''}/{vrf.name or ''}", name, "logical-router-interface-membership", status,
                    _scope(router), _scope(target) if target else None, vrf_path,
                    target.source_path if target else None, "interfaces", "one interface candidate" if target else "interface reference is missing or ambiguous",
                ))
    for imported in config.interface_imports:
        for name in imported.interfaces or ():
            edges.append(_reference_edge(imported, "interface-import", name, "interfaces", "vsys-interface-import", "interface",
                                         candidates("interface", name, imported)))
    for interface in (*config.interfaces, *config.interface_units):
        if interface.sdwan_interface_profile:
            edges.append(_reference_edge(interface, "interface", interface.sdwan_interface_profile,
                                         "sdwan_interface_profile", "sdwan-interface-profile", "sdwan-interface-profile",
                                         candidates("sdwan-interface-profile", interface.sdwan_interface_profile, interface)))
    for ha in config.ha_configs:
        ha_interfaces = ha.interface if isinstance(ha.interface, dict) else {}
        for field in ("ha1", "ha1-backup", "ha2", "ha2-backup", "ha3", "ha3-backup"):
            assignment = ha_interfaces.get(field)
            port = assignment.get("port") if isinstance(assignment, dict) else None
            if not isinstance(port, str) or not port:
                continue
            edges.append(PANTopologyRelationship(
                _object_id("ha-config", ha), None, "ha-config", "dedicated-ha-port", ha.name or "high-availability",
                port, "ha-interface-assignment", "SOURCE_ONLY", _scope(ha), None, ha.source_path, None,
                f"interface.{field}.port", "configured dedicated HA port identifier; physical wiring and operational state are not represented",
            ))

    # Expose IPsec associations on the logical tunnel interface only when the
    # relationship resolves uniquely in the same source scope.
    by_interface: dict[tuple[str, str], list[str]] = defaultdict(list)
    for edge in edges:
        if edge.relation_type == "ipsec-tunnel-interface" and edge.status == "RESOLVED" and edge.target_id:
            by_interface[(edge.target_scope or "", edge.target_name)].append(edge.source_name)
    interfaces = tuple(
        entry.__class__(**{
            **{field: getattr(entry, field) for field in entry.__dataclass_fields__},
            "attached_tunnels": tuple(dict.fromkeys(by_interface.get((entry.scope, entry.interface), ()))),
        })
        for entry in interfaces
    )
    return interfaces, tuple(edges)


def build_interface_topology(config: PANOSConfig) -> tuple[PANInterfaceTopologyEntry, ...]:
    """Compatibility API returning the interface projection only."""
    return build_topology_relationships(config)[0]
