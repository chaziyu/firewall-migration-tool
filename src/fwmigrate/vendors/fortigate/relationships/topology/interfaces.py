from __future__ import annotations

from dataclasses import dataclass

from ...model.network.interface import FGInterface
from ...model.config import FortiGateConfig

from .sdwan import resolve_sdwan_member_zone
from .context import TopologyBuildContext, build_topology_context
from ..references.index import ReferenceIndex
from ..references.models import ReferenceKind
from ..references.registration import build_reference_index
from ..references.resolver import resolve_scoped_reference


@dataclass(frozen=True, slots=True)
class InterfaceTopologyEntry:
    vdom: str
    name: str

    kind: str

    parent: str | None

    hierarchy_parent: str | None

    hierarchy_parent_index: int | None

    security_zones: tuple[str, ...]

    sdwan_zones: tuple[str, ...]

    # Object → parent → parent's parent.
    path: tuple[str, ...]

    # First aggregate encountered in the ancestry.
    aggregate: str | None

    # Final physical/terminal interfaces.
    physical_interfaces: tuple[str, ...]

    # Direct source membership is distinct from set-interface ancestry and
    # the transitively resolved physical leaves.
    members: tuple[str, ...]

    relationship_type: str | None

    fortilink: str

    issues: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class VPNTopologyEntry:
    vdom: str
    name: str

    attached_interface: str | None

    # VPN → attached interface → parent...
    path: tuple[str, ...]

    aggregate: str | None

    physical_interfaces: tuple[str, ...]

    issues: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class InterfaceTopology:
    interfaces: tuple[
        InterfaceTopologyEntry,
        ...
    ]

    vpns: tuple[
        VPNTopologyEntry,
        ...
    ]

    fortios_version: str | None = None


def build_interface_topology(
    config: FortiGateConfig,
    *,
    references: ReferenceIndex | None = None,
    source_metadata=None,
    topology_context: TopologyBuildContext | None = None,
) -> InterfaceTopology:
    references = (
        references
        or build_reference_index(config)
    )
    topology_context = topology_context if topology_context is not None else build_topology_context(config)
    ambiguous_interface_keys = {
        (item.vdom, item.name)
        for item in references.iter_duplicates()
        if item.kind == ReferenceKind.INTERFACE
    }

    scoped_interfaces = topology_context.interface_indexes_by_scope_name
    aggregate_members: dict[tuple[str, str], list[str]] = {}
    for item in config.network.interfaces:
        if item.vdom is None or not _is_aggregate(item):
            continue
        for member in _deduplicate(item.members):
            aggregate_members.setdefault((item.vdom, member), []).append(item.name)
    switch_members: dict[tuple[str, str], list[str]] = {}
    for switch in config.switching.virtual_switches:
        if switch.vdom is None:
            continue
        for port in switch.ports:
            switch_members.setdefault((switch.vdom, port.name), []).append(switch.name)
    software_members: dict[tuple[str, str], list[str]] = {}
    for switch in config.switching.software_switches:
        if switch.vdom is None:
            continue
        for member in _deduplicate(switch.members):
            software_members.setdefault((switch.vdom, member), []).append(switch.name)

    members_by_owner: dict[tuple[str, str], tuple[str, ...]] = {}
    relationship_by_owner: dict[tuple[str, str], str] = {}
    for interface in config.network.interfaces:
        owner = (interface.vdom, interface.name)
        if interface.members:
            members_by_owner[owner] = tuple(_deduplicate(interface.members))
            relationship_by_owner[owner] = "aggregate" if _is_aggregate(interface) else "member"
    for switch in config.switching.software_switches:
        if switch.vdom is None:
            continue
        owner = (switch.vdom, switch.name)
        if owner not in members_by_owner:
            members_by_owner[owner] = tuple(_deduplicate(switch.members))
            relationship_by_owner[owner] = "software_switch"
    for switch in config.switching.virtual_switches:
        if switch.vdom is None:
            continue
        owner = (switch.vdom, switch.name)
        if owner not in members_by_owner:
            members_by_owner[owner] = tuple(_deduplicate([port.name for port in switch.ports]))
            relationship_by_owner[owner] = "hardware_switch"
    security_zones: dict[tuple[str, str], list[str]] = {}
    for zone in config.network.zones:
        if zone.vdom is None:
            continue
        for member in zone.members:
            security_zones.setdefault((zone.vdom, member), []).append(zone.name)
    sdwan_zones: dict[tuple[str, str], list[str]] = {}
    for sdwan in config.network.sdwan_settings:
        if sdwan.vdom is None:
            continue
        sdwan_index = topology_context.sdwan_index(sdwan)
        for member in sdwan.members:
            zone, resolution = resolve_sdwan_member_zone(sdwan, member, index=sdwan_index)
            # Preserve explicit source labels; add only resolved vendor defaults.
            name = member.zone or (zone if resolution == "Default" else None)
            if member.interface and name:
                sdwan_zones.setdefault((sdwan.vdom, member.interface), []).append(name)

    hierarchy_parent_indexes: dict[int, int] = {}
    hierarchy_issues: dict[int, list[str]] = {}
    for index, item in enumerate(config.network.interfaces):
        if item.vdom is None:
            continue
        parent_names = [item.interface] if item.interface else []
        parent_names.extend(aggregate_members.get((item.vdom, item.name), ()))
        parent_names.extend(switch_members.get((item.vdom, item.name), ()))
        parent_names.extend(software_members.get((item.vdom, item.name), ()))
        candidates: list[int] = []
        for parent_name in dict.fromkeys(parent_names):
            matches = scoped_interfaces.get((item.vdom, parent_name), [])
            if len(matches) == 1:
                if matches[0] not in candidates:
                    candidates.append(matches[0])
            elif len(matches) > 1:
                hierarchy_issues.setdefault(index, []).append(
                    f"Topology parent {parent_name!r} is ambiguous in VDOM {item.vdom!r}."
                )
            else:
                hierarchy_issues.setdefault(index, []).append(
                    f"Topology parent {parent_name!r} was not found in VDOM {item.vdom!r}."
                )
        if len(candidates) == 1:
            hierarchy_parent_indexes[index] = candidates[0]
        elif len(candidates) > 1:
            hierarchy_issues.setdefault(index, []).append(
                "Multiple topology parents were configured; no parent was selected."
            )

    for child, parent in tuple(hierarchy_parent_indexes.items()):
        cursor = parent
        visited = {child}
        while cursor in hierarchy_parent_indexes and cursor not in visited:
            visited.add(cursor)
            cursor = hierarchy_parent_indexes[cursor]
        if cursor in visited:
            hierarchy_parent_indexes.pop(child, None)
            hierarchy_issues.setdefault(child, []).append(
                "Interface parent cycle detected; this edge was left unresolved."
            )

    aggregate_owners: dict[tuple[str, str], list[str]] = {}
    physical_cache: dict[
        tuple[str, str],
        tuple[tuple[str, ...], tuple[str, ...]],
    ] = {}
    for aggregate in config.network.interfaces:
        if aggregate.vdom is None or not _is_aggregate(aggregate):
            continue
        for member_name in _deduplicate(aggregate.members):
            owners = aggregate_owners.setdefault(
                (aggregate.vdom, member_name),
                [],
            )
            if aggregate.name not in owners:
                owners.append(aggregate.name)

    interfaces = tuple(
        _resolve_interface(
            interface,
            references,
            hierarchy_parent=(
                config.network.interfaces[hierarchy_parent_indexes[index]].name
                if index in hierarchy_parent_indexes else None
            ),
            hierarchy_parent_index=hierarchy_parent_indexes.get(index),
            hierarchy_issues=hierarchy_issues.get(index, ()),
            security_zones=tuple(dict.fromkeys(security_zones.get((interface.vdom, interface.name), ()))),
            sdwan_zones=tuple(dict.fromkeys(sdwan_zones.get((interface.vdom, interface.name), ()))),
            aggregate_owners=aggregate_owners.get(
                (interface.vdom, interface.name),
                (),
            ),
            physical_cache=physical_cache,
            ambiguous_interface_keys=ambiguous_interface_keys,
            members=members_by_owner.get((interface.vdom, interface.name), ()),
            relationship_type=relationship_by_owner.get((interface.vdom, interface.name)),
            members_by_owner=members_by_owner,
        )
        for index, interface in enumerate(config.network.interfaces)
    )

    by_key = {
        (
            item.vdom,
            item.name,
        ): item
        for item in interfaces
    }

    vpns: list[VPNTopologyEntry] = []

    for vpn in config.vpn.ipsec_phase1:
        issues: list[str] = []

        if not vpn.interface:
            vpns.append(
                VPNTopologyEntry(
                    vdom=vpn.vdom,
                    name=vpn.name,
                    attached_interface=None,
                    path=(vpn.name,),
                    aggregate=None,
                    physical_interfaces=(),
                    issues=(
                        "VPN has no explicit interface.",
                    ),
                )
            )
            continue

        topology = by_key.get(
            (
                vpn.vdom,
                vpn.interface,
            )
        )

        if topology is None:
            issues.append(
                "Attached interface "
                f"{vpn.interface!r} was not found."
            )

            vpns.append(
                VPNTopologyEntry(
                    vdom=vpn.vdom,
                    name=vpn.name,
                    attached_interface=vpn.interface,
                    path=(
                        vpn.name,
                        vpn.interface,
                    ),
                    aggregate=None,
                    physical_interfaces=(),
                    issues=tuple(issues),
                )
            )
            continue

        vpns.append(
            VPNTopologyEntry(
                vdom=vpn.vdom,
                name=vpn.name,
                attached_interface=vpn.interface,
                path=(
                    vpn.name,
                    *topology.path,
                ),
                aggregate=topology.aggregate,
                physical_interfaces=(
                    topology.physical_interfaces
                ),
                issues=topology.issues,
            )
        )

    return InterfaceTopology(
        interfaces=interfaces,
        vpns=tuple(vpns),
        fortios_version=getattr(source_metadata, "fortios_version", None),
    )


def _resolve_interface(
    interface: FGInterface,
    references: ReferenceIndex,
    *,
    hierarchy_parent: str | None,
    hierarchy_parent_index: int | None,
    hierarchy_issues: tuple[str, ...] | list[str],
    security_zones: tuple[str, ...],
    sdwan_zones: tuple[str, ...],
    aggregate_owners: tuple[str, ...] | list[str] = (),
    physical_cache: dict[
        tuple[str, str],
        tuple[tuple[str, ...], tuple[str, ...]],
    ],
    ambiguous_interface_keys: set[tuple[str, str]],
    members: tuple[str, ...],
    relationship_type: str | None,
    members_by_owner: dict[tuple[str, str], tuple[str, ...]],
) -> InterfaceTopologyEntry:
    path: list[str] = [
        interface.name
    ]

    issues: list[str] = list(hierarchy_issues)
    aggregate_owners = tuple(aggregate_owners)

    aggregate: str | None = (
        interface.name
        if _is_aggregate(interface)
        else None
    )

    current = interface

    seen = {
        interface.name
    }

    while current.interface:
        parent_name = current.interface

        if parent_name in seen:
            issues.append(
                "Interface parent cycle detected at "
                f"{parent_name!r}."
            )
            break

        seen.add(parent_name)
        path.append(parent_name)

        parent_status, parent = resolve_scoped_reference(
            references, kind=ReferenceKind.INTERFACE, vdom=interface.vdom, name=parent_name,
        )

        if parent_status != "Resolved":
            issues.append(
                "Parent interface "
                f"{parent_name!r} was {'ambiguous' if parent_status == 'Ambiguous' else 'not found'}."
            )
            break

        if (
            aggregate is None
            and _is_aggregate(parent)
        ):
            aggregate = parent.name

        current = parent

    if len(aggregate_owners) > 1:
        issues.append(
            "Interface belongs to multiple aggregates: "
            f"{', '.join(repr(name) for name in aggregate_owners)}."
        )

    if aggregate is None and len(aggregate_owners) == 1:
        aggregate = aggregate_owners[0]
    elif (
        aggregate is not None
        and aggregate_owners
        and aggregate not in aggregate_owners
    ):
        issues.append(
            "Reverse aggregate membership conflicts with parent-derived "
            f"aggregate {aggregate!r}: "
            f"{', '.join(repr(name) for name in aggregate_owners)}."
        )

    physical_interfaces, physical_issues = (
        _resolve_physical_interfaces(
            interface,
            references,
            seen=set(),
            cache=physical_cache,
            ambiguous_interface_keys=ambiguous_interface_keys,
            members_by_owner=members_by_owner,
        )
    )
    if ((interface.vdom, interface.name) not in ambiguous_interface_keys
            and not any("cycle detected" in message.lower() for message in physical_issues)):
        physical_cache[(interface.vdom, interface.name)] = (
            tuple(physical_interfaces),
            tuple(physical_issues),
        )

    issues.extend(
        physical_issues
    )

    return InterfaceTopologyEntry(
        vdom=interface.vdom,
        name=interface.name,
        kind=_interface_kind(interface, relationship_type),
        parent=interface.interface,
        hierarchy_parent=hierarchy_parent,
        hierarchy_parent_index=hierarchy_parent_index,
        security_zones=security_zones,
        sdwan_zones=sdwan_zones,
        path=tuple(path),
        aggregate=aggregate,
        physical_interfaces=tuple(
            _deduplicate(
                physical_interfaces
            )
        ),
        members=members,
        relationship_type=relationship_type,
        fortilink=("enabled" if (interface.fortilink or "").lower() == "enable" else "disabled" if (interface.fortilink or "").lower() == "disable" else "unknown"),
        issues=tuple(
            _deduplicate(issues)
        ),
    )


def _resolve_physical_interfaces(
    interface: FGInterface,
    references: ReferenceIndex,
    *,
    seen: set[str],
    cache: dict[
        tuple[str, str],
        tuple[tuple[str, ...], tuple[str, ...]],
    ],
    ambiguous_interface_keys: set[tuple[str, str]],
    members_by_owner: dict[tuple[str, str], tuple[str, ...]],
) -> tuple[list[str], list[str]]:
    if interface.name in seen:
        return (
            [],
            [
                "Interface topology cycle detected "
                f"at {interface.name!r}."
            ],
        )

    cache_key = (interface.vdom, interface.name)
    cache_allowed = cache_key not in ambiguous_interface_keys
    cached = cache.get(cache_key) if cache_allowed else None
    if cached is not None:
        return (
            list(cached[0]),
            list(cached[1]),
        )

    seen = {
        *seen,
        interface.name,
    }

    # Aggregate, hardware-switch, and software-switch member edges all
    # originate in explicit configuration and stay scoped to the interface.
    configured_members = members_by_owner.get((interface.vdom, interface.name), ())
    if configured_members:
        physical: list[str] = []
        issues: list[str] = []
        for member_name in configured_members:
            member_status, member = resolve_scoped_reference(
                references, kind=ReferenceKind.INTERFACE, vdom=interface.vdom, name=member_name,
            )

            if member_status != "Resolved":
                issues.append(
                    "Aggregate member "
                    f"{member_name!r} was {'ambiguous' if member_status == 'Ambiguous' else 'not found'}."
                )
                continue

            member_physical, member_issues = (
                _resolve_physical_interfaces(
                    member,
                    references,
                    seen=seen,
                    cache=cache,
                    ambiguous_interface_keys=ambiguous_interface_keys,
                    members_by_owner=members_by_owner,
                )
            )

            physical.extend(
                member_physical
            )

            issues.extend(
                member_issues
            )

        if cache_allowed and not issues:
            cache[cache_key] = (tuple(physical), ())
        return physical, issues

    if _is_aggregate(interface):
        return ([], ["Aggregate/redundant interface has no configured members."])

    if (interface.type or "").lower() == "switch":
        return ([], ["Switch interface has no resolved configured members."])

    # VLAN / logical child.
    if interface.interface:
        parent_status, parent = resolve_scoped_reference(
            references, kind=ReferenceKind.INTERFACE, vdom=interface.vdom, name=interface.interface,
        )

        if parent_status != "Resolved":
            return (
                [],
                [
                    "Parent interface "
                    f"{interface.interface!r} "
                    f"was {'ambiguous' if parent_status == 'Ambiguous' else 'not found'}."
                ],
            )

        physical, issues = _resolve_physical_interfaces(
            parent,
            references,
            seen=seen,
            cache=cache,
            ambiguous_interface_keys=ambiguous_interface_keys,
            members_by_owner=members_by_owner,
        )
        if cache_allowed and not issues:
            cache[cache_key] = (tuple(physical), ())
        return physical, issues

    # Terminal interface.
    if _requires_resolvable_parent(
        interface
    ):
        return (
            [],
            [
                "Logical interface has no resolvable "
                "physical parent."
            ],
        )

    if _is_logical_without_parent(interface):
        return (
            [],
            [],
        )

    physical = [interface.name]
    if cache_allowed:
        cache[cache_key] = (tuple(physical), ())
    return physical, []


def _is_aggregate(
    interface: FGInterface,
) -> bool:
    interface_type = (
        interface.type or ""
    ).lower()

    return (
        bool(interface.members)
        or interface_type
        in {
            "aggregate",
            "redundant",
        }
    )


def _interface_kind(
    interface: FGInterface,
    relationship_type: str | None = None,
) -> str:
    if relationship_type in {"hardware_switch", "software_switch"}:
        return relationship_type
    interface_type = (
        interface.type or ""
    ).lower()

    if _is_aggregate(interface):
        return "aggregate"

    if interface_type == "switch":
        return "switch"

    if (
        interface.vlanid is not None
        or interface_type == "vlan"
    ):
        return "vlan"

    if (
        "tunnel" in interface_type
        or interface_type
        in {
            "ipsec",
            "gre",
        }
    ):
        return "tunnel"

    if interface.interface:
        return "logical"

    return "physical"


def _requires_resolvable_parent(
    interface: FGInterface,
) -> bool:
    interface_type = (
        interface.type or ""
    ).lower()

    return interface_type == "vlan"


def _is_logical_without_parent(
    interface: FGInterface,
) -> bool:
    interface_type = (
        interface.type or ""
    ).lower()

    return interface_type in {
        "loopback",
        "tunnel",
        "ipsec",
        "gre",
        "vdom-link",
    }


def _deduplicate(
    values: list[str],
) -> list[str]:
    return list(
        dict.fromkeys(values)
    )
