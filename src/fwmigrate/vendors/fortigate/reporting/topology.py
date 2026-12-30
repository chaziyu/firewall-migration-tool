"""Shared FortiGate SD-WAN topology row projection."""

from __future__ import annotations

import ipaddress

from ..model.network.sdwan import FGSDWANSettings
from ..relationships.topology.context import TopologyBuildContext, build_topology_context
from .network import sdwan_member_values

_INTERFACE_TYPE_LABELS = {
    "physical": "Physical",
    "vlan": "VLAN",
    "aggregate": "Aggregate",
    "redundant": "Redundant",
    "tunnel": "IPsec",
    "ipsec": "IPsec",
    "loopback": "Loopback",
    "switch": "Switch",
    "hard-switch": "Switch",
    "software-switch": "Software switch",
    "vap-switch": "VAP switch",
    "wl-mesh": "Mesh",
    "emac-vlan": "EMAC VLAN",
}

_ADDRESSING_MODE_LABELS = {
    "pppoe": "PPPoE",
    "dhcp": "DHCP",
}


def _format_interface_type(
    link_type: str | None,
    addressing_mode: str | None = None,
    *,
    is_vpn: bool = False,
) -> str:
    """Return a concise human-readable type combining link type and addressing mode."""
    if is_vpn:
        return "IPsec"
    raw_type = (link_type or "").strip().lower()
    base = _INTERFACE_TYPE_LABELS.get(raw_type, link_type.strip() if link_type else "Interface")
    raw_mode = (addressing_mode or "").strip().lower()
    mode_label = _ADDRESSING_MODE_LABELS.get(raw_mode)
    if mode_label and mode_label.lower() != base.lower():
        return f"{base} / {mode_label}"
    return base


def _resolve_scoped_interface(
    config,
    topology,
    scope: str | None,
    name: str | None,
    *,
    topology_context: TopologyBuildContext | None = None,
):
    """Resolve an exact same-VDOM interface and its topology entry without guessing."""
    if not scope or not name:
        return None, None, False
    key = (scope, name)
    if topology_context is None:
        interfaces = [item for item in config.network.interfaces if item.vdom == scope and item.name == name]
        tops = [item for item in topology.interfaces if item.vdom == scope and item.name == name]
    else:
        interfaces = topology_context.interfaces_by_scope_name.get(key, ())
        tops = topology_context.interface_topology_by_scope_name.get(key, ())
    ambiguous = len(interfaces) > 1 or len(tops) > 1
    if ambiguous:
        return None, None, True
    return (
        interfaces[0] if interfaces else None,
        tops[0] if tops else None,
        False,
    )


def _format_ip_cidr(value: str | None) -> str | None:
    """Normalize 'IP MASK' strings into CIDR notation; preserve unparseable values verbatim."""
    if not value or not isinstance(value, str):
        return value
    text = value.strip()
    if not text:
        return None
    parts = text.split()
    if len(parts) == 2:
        try:
            return str(ipaddress.ip_interface(f"{parts[0]}/{parts[1]}"))
        except ValueError:
            return text
    return text


def _format_zone_relationship(member_count: int) -> str:
    if member_count == 0:
        return "No members"
    return "1 member" if member_count == 1 else f"{member_count} members"


def sdwan_topology_rows(config, derived, sdwan: FGSDWANSettings, owner_id: str) -> list[dict]:
    """Project configured SD-WAN network connectivity into a recursive tree.

    Includes zones, members, VPN underlays, physical parents, and aggregate
    members. Rules, health checks, and consumer references remain in their
    dedicated subsections and Excel sheets.
    """
    topology_context = getattr(derived, "topology_context", None)
    if topology_context is None:
        topology_context = build_topology_context(config)
        topology_context.bind_interface_topology(derived.topology)
    sdwan_index = topology_context.sdwan_index(sdwan)

    rows = []

    def add(
        name,
        kind,
        relation,
        resolution,
        parent=None,
        evidence=None,
        target=None,
        *,
        ip=None,
        gateway=None,
        addressing_mode=None,
        vlan_id=None,
        issues=None,
    ):
        identity = f"{owner_id}:{len(rows)}"
        rows.append(
            {
                "id": identity,
                "parent_id": parent,
                "name": name,
                "kind": kind,
                "relationship": relation,
                "resolution": resolution,
                "target": target,
                "vdom": sdwan.vdom,
                "evidence": evidence,
                "ip": _format_ip_cidr(ip),
                "gateway": gateway,
                "addressing_mode": addressing_mode,
                "vlan_id": vlan_id,
                "issues": list(issues) if issues else [],
            }
        )
        return identity

    def add_interface_ancestry(
        start_name: str,
        parent_id: str,
        first_relation: str,
        *,
        include_self: bool,
        visited: set[str],
    ):
        if not start_name or start_name in visited:
            return
        iface, top, ambiguous = _resolve_scoped_interface(
            config,
            derived.topology,
            sdwan.vdom,
            start_name,
            topology_context=topology_context,
        )
        if ambiguous:
            add(
                start_name,
                "Interface",
                first_relation,
                "Ambiguous",
                parent_id,
                evidence="Multiple same-VDOM matches",
                issues=["Ambiguous same-VDOM interface"],
            )
            return
        raw_type = top.kind if top else (iface.type if iface else None)
        mode = iface.mode if iface else None
        ip = iface.ip if iface else None
        top_issues = list(top.issues) if top and top.issues else []
        current_parent = parent_id
        next_visited = visited | {start_name}
        if include_self:
            kind_label = _format_interface_type(raw_type, mode)
            resolution = "Reported" if (iface or top) else "Unresolved"
            current_parent = add(
                start_name,
                kind_label,
                first_relation,
                resolution,
                parent_id,
                evidence=raw_type,
                ip=ip,
                addressing_mode=mode,
                vlan_id=getattr(iface, "vlanid", None) if iface else None,
                issues=(
                    top_issues
                    if top_issues
                    else (["Unresolved interface"] if resolution == "Unresolved" else None)
                ),
            )
        # Walk direct parent (e.g. VLAN / PPPoE -> physical or aggregate parent).
        direct_parent = (top.parent if top else None) or (iface.interface if iface else None)
        if direct_parent and direct_parent not in next_visited:
            add_interface_ancestry(
                direct_parent, current_parent, "Physical parent", include_self=True, visited=next_visited
            )
        # Expand aggregate/redundant members when no parent hides them.
        members = (top.members if top and top.members else None) or (
            tuple(iface.members) if iface and iface.members and (raw_type in {"aggregate", "redundant"}) else ()
        )
        for member_name in members:
            if member_name and member_name not in next_visited:
                add_interface_ancestry(
                    member_name, current_parent, "Aggregate member", include_self=True, visited=next_visited
                )

    zone_ids = {}
    zone_rows = {}
    zone_member_counts: dict[str, int] = {}
    for zone in sdwan.zones:
        status = "Resolved" if len(sdwan_index.zones_by_name.get(zone.name, ())) == 1 else "Ambiguous"
        identity = add(
            zone.name,
            "Zone",
            "No members",
            status,
            issues=["Duplicate zone definition"] if status == "Ambiguous" else None,
        )
        if status == "Resolved":
            zone_ids[zone.name] = identity
            zone_rows[zone.name] = rows[-1]

    unmatched = None
    for member in sdwan.members:
        values = sdwan_member_values(
            config,
            derived.topology,
            sdwan,
            member,
            topology_context=topology_context,
        )
        effective_zone = values["effective_zone"]
        parent = zone_ids.get(effective_zone)
        if parent is None:
            if unmatched is None:
                unmatched = add("Unresolved membership", "Group", "Review", "Unresolved")
            parent = unmatched
        else:
            zone_member_counts[effective_zone] = zone_member_counts.get(effective_zone, 0) + 1

        iface, top, ambiguous = _resolve_scoped_interface(
            config,
            derived.topology,
            sdwan.vdom,
            member.interface,
            topology_context=topology_context,
        )
        is_vpn = values["link_type"] == "IPsec"
        kind_label = _format_interface_type(
            values["link_type"],
            values["addressing_mode"],
            is_vpn=is_vpn,
        )
        member_issues = []
        if values["zone_resolution"] in {"Ambiguous", "Unresolved"}:
            member_issues.append(f"Zone {values['zone_resolution'].lower()}")
        if values["interface_resolution"] in {"Ambiguous", "Unresolved"}:
            member_issues.append(f"Interface {values['interface_resolution'].lower()}")
        if top and top.issues:
            member_issues.extend(top.issues)

        identity = add(
            f"{member.interface or 'Unreported interface'} (#{member.seq_num})",
            kind_label,
            "Member",
            values["zone_resolution"],
            parent,
            evidence=values["link_type"],
            ip=iface.ip if iface and not ambiguous else None,
            gateway=member.gateway,
            addressing_mode=values["addressing_mode"],
            vlan_id=getattr(iface, "vlanid", None) if iface and not ambiguous else None,
            issues=member_issues,
        )

        visited = {member.interface} if member.interface else set()
        if values["vpn_underlay"]:
            add_interface_ancestry(
                values["vpn_underlay"], identity, "VPN underlay", include_self=True, visited=visited
            )
        elif member.interface and not ambiguous:
            add_interface_ancestry(member.interface, identity, "Physical parent", include_self=False, visited=set())

    for zone_name, row in zone_rows.items():
        row["relationship"] = _format_zone_relationship(zone_member_counts.get(zone_name, 0))

    by_parent = {}
    for row in rows:
        by_parent.setdefault(row["parent_id"], []).append(row)

    def flatten(parent, depth=0):
        for row in by_parent.get(parent, ()):
            yield {**row, "depth": depth}
            yield from flatten(row["id"], depth + 1)

    return list(flatten(None))
