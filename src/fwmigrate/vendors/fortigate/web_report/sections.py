"""FortiGate web report section builders."""

from __future__ import annotations

from collections import defaultdict
from typing import Any


from ..report_values import address_value
from ..address_semantics import classify_address
from fwmigrate.source_reporting.address_presentation import address_object_id, project_address
from ..derived import DerivedViews
from ..relationships.managed_switch_topology import port_identity
from ..model.source import FGConfig
from ..validation.index import ValidationIssueIndex



from .shared import _messages, _review, _source_details


def _managed_switch_port_rows(config: FGConfig, derived: DerivedViews) -> list[dict[str, Any]]:
    topology = {item.identity: item for item in derived.managed_switch_topology.ports}
    rows = []
    for switch in config.managed_switches:
        for port in switch.ports:
            identity = port_identity(switch, port)
            relation = topology.get(identity)
            rows.append({
                **_source_details(port),
                "switch_id": switch.switch_id,
                "switch_name": switch.name,
                "vdom": switch.owner_vdom or switch.vdom,
                "port_name": port.port_name,
                "topology_identity": identity,
                "configured_vlan": port.vlan,
                "allowed_vlans": list(port.allowed_vlans),
                "untagged_vlans": list(port.untagged_vlans),
                "configured_trunk": port.trunk,
                "trunk_members": list(relation.trunk_members) if relation else [],
                "trunk_member_of": list(relation.trunk_member_of) if relation else [],
                "vlan_relationships": [
                    {
                        "relationship_type": edge.relationship_type,
                        "configured_name": edge.configured_name,
                        "target_id": edge.target_id,
                        "resolution": edge.resolution,
                        "fortilink_interface": edge.fortilink_interface,
                        "vlan_id": edge.target_vlan_id,
                    }
                    for edge in (relation.vlan_relationships if relation else ())
                ],
                "mclag_peer_ids": list(relation.mclag_peer_ids) if relation else [],
                "relationship_issues": list(relation.issues) if relation else [],
                "fortilink_port": port.fortilink_port,
                "mclag_icl_port": port.mclag_icl_port,
                "p2p_port": port.p2p_port,
                "stacking_port": port.stacking_port,
                "physical_link_evidence": "configuration only",
            })
    return rows

def _interface_topology_rows(
    interfaces: list[dict[str, Any]],
    vpns: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    # Row IDs are positional so even malformed duplicate source identities remain visible.
    rows = [dict(row, topology_id=f"interface:{index}") for index, row in enumerate(interfaces)]
    names: dict[tuple[str, str], list[int]] = defaultdict(list)
    for index, row in enumerate(rows):
        names[(row.get("vdom") or "", row["name"])].append(index)

    parents: dict[int, int] = {}
    children: dict[int, list[int]] = defaultdict(list)
    for child, row in enumerate(rows):
        parent = row.get("hierarchy_parent_index")
        if isinstance(parent, int) and 0 <= parent < len(rows) and parent != child:
            parents[child] = parent
            children[parent].append(child)

    vpn_rows = [dict(vpn, topology_id=f"vpn:{index}", kind="vpn", role=None, status=None, members=[])
                for index, vpn in enumerate(vpns)]
    vpn_children: dict[int, list[int]] = defaultdict(list)
    for vpn_index, vpn in enumerate(vpn_rows):
        scope = vpn.get("vdom") or "root"
        attached = vpn.get("interface")
        matches = names.get((scope, attached), []) if attached else []
        if len(matches) == 1:
            vpn_children[matches[0]].append(vpn_index)
            vpn["topology_parent_id"] = rows[matches[0]]["topology_id"]
        else:
            vpn["topology_parent_id"] = None
            if attached:
                vpn["topology_issues"] = [f"VPN attachment interface {attached!r} is {'missing' if not matches else 'ambiguous'} in VDOM {scope!r}."]
            else:
                vpn["topology_issues"] = []

    rank = {"aggregate": 0, "hardware_switch": 0, "software_switch": 0, "switch": 0, "physical": 1, "vlan": 2, "logical": 3, "tunnel": 4}
    sort_key = lambda index: (rank.get(rows[index].get("kind"), 5), rows[index]["name"])
    roots = sorted((index for index in range(len(rows)) if index not in parents), key=sort_key)
    symbols = {
        "aggregate": "◆",
        "hardware_switch": "▰",
        "software_switch": "▱",
        "switch": "▱",
        "physical": "●",
        "vlan": "▣",
        "logical": "◇",
        "tunnel": "◇",
        "vpn": "◈",
    }
    result: list[dict[str, Any]] = []
    def emit_interface(index: int, depth: int = 0, prefix: str = "", child_indent: str = "") -> None:
        row = rows[index]
        row["topology_parent_id"] = rows[parents[index]]["topology_id"] if index in parents else None
        row["topology_child_count"] = len(children[index]) + len(vpn_children[index])
        row["topology_depth"] = depth
        row["display_name"] = f"{prefix}{symbols.get(row.get('kind'), '◇')} {row['name']}"
        result.append(row)
        child_entries = [("interface", child) for child in sorted(children[index], key=sort_key)]
        child_entries.extend(("vpn", child) for child in sorted(vpn_children[index], key=lambda child: vpn_rows[child]["name"]))
        for child_index, (child_type, child) in enumerate(child_entries):
            last = child_index == len(child_entries) - 1
            prefix = child_indent + ("└─ " if last else "├─ ")
            next_indent = child_indent + ("   " if last else "│  ")
            if child_type == "interface":
                emit_interface(child, depth + 1, prefix, next_indent)
                continue
            vpn = vpn_rows[child]
            vpn["ip"] = vpn.get("remote_gateway")
            vpn["parent"] = vpn.get("interface")
            vpn["topology_child_count"] = 0
            vpn["topology_depth"] = depth + 1
            vpn["topology_issues"] = vpn.get("topology_issues", [])
            vpn["display_name"] = f"{prefix}{symbols['vpn']} {vpn['name']}"
            result.append(vpn)

    for index in roots:
        emit_interface(index)
    emitted = {row["topology_id"] for row in result}
    for index in range(len(rows)):
        if rows[index]["topology_id"] not in emitted:
            rows[index]["topology_issues"].append("Topology cycle prevented this row from being attached; shown at root.")
            emit_interface(index)
    for vpn in vpn_rows:
        if vpn["topology_parent_id"] is None:
            vpn["ip"] = vpn.get("remote_gateway")
            vpn["parent"] = vpn.get("interface")
            vpn["topology_child_count"] = 0
            vpn["topology_depth"] = 0
            vpn["display_name"] = f"{symbols['vpn']} {vpn['name']}"
            result.append(vpn)
    return result

def _address_rows(config: FGConfig, issue_index: ValidationIssueIndex, fortios_version: str | None = None,
                  references: dict[str, list[dict[str, Any]]] | None = None) -> list[dict[str, Any]]:
    rows = []
    occurrences: dict[tuple[str | None, str, str], int] = defaultdict(int)
    for item in config.addresses:
        section = "firewall address6" if item.address_family == "ipv6" else "firewall address"
        occurrence_key = (item.vdom, section, item.name)
        occurrence = occurrences.get(occurrence_key, 0)
        occurrences[occurrence_key] = occurrence + 1
        semantics = classify_address(item, fortios_version=fortios_version)
        rows.append({
            "name": item.name,
            "vdom": item.vdom,
            "address_family": item.address_family,
            "type": item.type,
            "value": address_value(item),
            **project_address(
                vendor="fortigate",
                identity=("fortigate", item.vdom, section, item.address_family, item.name, occurrence),
                name=item.name,
                scope_id=item.vdom,
                source_section=section,
                source_path=None,
                source_type=item.type,
                configured_family=item.address_family,
                semantics=semantics,
                selector_interface=item.interface,
                associated_interface=item.associated_interface,
            ),
            "incoming_references": (references or {}).get(address_object_id(
                ("fortigate", item.vdom, section, item.address_family, item.name, occurrence)
            ), []),
            "selector_interface": item.interface, "country": item.country, "macaddr": item.macaddr,
            "sub_type": item.sub_type, "obj_tag": item.obj_tag, "obj_type": item.obj_type, "tag_type": item.tag_type,
            "associated_interface": item.associated_interface,
            "comment": item.comment,
            "review": _review(
                _messages(
                    issue_index,
                    vdom=item.vdom,
                    names=(item.name,),
                    domains=("address", "address6"),
                )
            ),
        })
    return rows
