"""Read-only derived Junos interface topology."""

from __future__ import annotations

import json

from .resolver import JuniperReferenceResolver


def build_juniper_interface_topology(context, scope: str) -> tuple[dict, ...]:
    interfaces = context.interfaces
    resolver = JuniperReferenceResolver(context)
    members: dict[str, list[str]] = {}
    redundant_members: dict[str, list[str]] = {}
    for interface in interfaces.values():
        if interface.aggregate_parent:
            members.setdefault(interface.aggregate_parent, []).append(interface.name)
        if interface.redundant_parent:
            redundant_members.setdefault(interface.redundant_parent, []).append(interface.name)

    def kind(name: str) -> str | None:
        if name.startswith("irb"):
            return "irb"
        if name.startswith("ae"):
            return "aggregate-ethernet"
        if name.startswith("reth"):
            return "redundant-ethernet"
        if name.startswith("lo0"):
            return "loopback"
        if name == "st0":
            return "secure-tunnel"
        return None

    rows = []
    zone_memberships: dict[str, list[str]] = {}
    for zone in context.zones.values():
        for name in zone.interfaces:
            zone_memberships.setdefault(name, []).append(zone.name)
    routing_memberships: dict[str, list[str]] = {}
    for instance in context.routing_instances.values():
        for name in instance.interfaces:
            routing_memberships.setdefault(name, []).append(instance.name)

    names = dict.fromkeys((*interfaces, *members, *redundant_members))
    for name in names:
        interface = interfaces.get(name)
        cluster = resolver.resolve_reth_cluster(name)
        row = {
            "context": scope,
            "interface": name,
            "unit": None,
            "parent": None,
            "name": name,
            "interface_type": kind(name),
            "aggregate_parent": interface.aggregate_parent if interface else None,
            "redundant_parent": interface.redundant_parent if interface else None,
            "redundancy_group": cluster["redundancy_group"] or (interface.redundancy_group if interface else None),
            "aggregate_members": tuple(members.get(name, ())),
            "redundant_members": tuple(redundant_members.get(name, ())),
            "zone_memberships": tuple(zone_memberships.get(name, ())),
            "routing_instance_memberships": tuple(routing_memberships.get(name, ())),
            "aggregate_parent_resolved": not interface.aggregate_parent or interface.aggregate_parent in interfaces if interface else False,
            "redundant_parent_resolved": not interface.redundant_parent or interface.redundant_parent in interfaces if interface else False,
            "source_present": interface is not None,
        }
        rows.append(row)
        if interface:
            rows.extend({
                **row,
                "unit": unit.unit,
                "parent": name,
                "name": f"{name}.{unit.unit}",
                "zone_memberships": tuple(zone_memberships.get(f"{name}.{unit.unit}", zone_memberships.get(name, ()))),
                "routing_instance_memberships": tuple(routing_memberships.get(f"{name}.{unit.unit}", routing_memberships.get(name, ()))),
            } for unit in interface.units.values())
    # Keep identity local to a logical system/tenant. Physical membership is
    # a separate configured relationship, not a second hierarchy parent.
    def identity(name):
        return json.dumps([scope, name], ensure_ascii=False, separators=(",", ":"))

    child_counts: dict[str, int] = {}
    for row in rows:
        if row["parent"] is not None:
            child_counts[row["parent"]] = child_counts.get(row["parent"], 0) + 1
    for row in rows:
        parent = row["parent"]
        row.update(
            scope=scope,
            topology_id=identity(row["name"]),
            topology_parent_id=identity(parent) if parent is not None else None,
            topology_depth=1 if parent is not None else 0,
            topology_child_count=child_counts.get(row["name"], 0),
        )
    return tuple(rows)


__all__ = ["build_juniper_interface_topology"]
