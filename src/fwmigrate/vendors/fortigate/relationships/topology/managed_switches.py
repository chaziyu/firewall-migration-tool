from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass

from ...model.network.interface import FGInterface
from ...model.switching.managed_switch import FGManagedSwitch, FGManagedSwitchPort
from ...model.config import FortiGateConfig
from ..references.index import ReferenceIndex
from ..references.models import ReferenceKind
from ..references.resolver import resolve_scoped_reference
from .context import TopologyBuildContext, build_topology_context


@dataclass(frozen=True, slots=True)
class ManagedSwitchTopologyEdge:
    source_id: str
    relationship_type: str
    configured_name: str | None
    target_id: str | None
    resolution: str
    evidence: str
    operational_status: str = "Unknown"
    target_vlan_id: int | None = None
    fortilink_interface: str | None = None
    vdom: str | None = None


@dataclass(frozen=True, slots=True)
class ManagedSwitchTopologyFinding:
    code: str
    message: str
    vdom: str | None
    switch_id: str
    port_name: str
    field: str


@dataclass(frozen=True, slots=True)
class ManagedSwitchPortTopology:
    identity: str
    switch_identity: str
    vdom: str | None
    switch_id: str
    switch_name: str | None
    port_name: str
    port_type: str | None
    trunk_members: tuple[str, ...]
    trunk_member_of: tuple[str, ...]
    vlan_relationships: tuple[ManagedSwitchTopologyEdge, ...]
    mclag_peer_ids: tuple[str, ...]
    issues: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ManagedSwitchTopology:
    ports: tuple[ManagedSwitchPortTopology, ...]
    edges: tuple[ManagedSwitchTopologyEdge, ...]
    findings: tuple[ManagedSwitchTopologyFinding, ...]


def _identity(*parts: str | None) -> str:
    return json.dumps(parts, ensure_ascii=True, separators=(",", ":"))


def switch_identity(switch: FGManagedSwitch) -> str:
    return f"managed-switch:{_identity(switch.owner_vdom or switch.vdom, switch.switch_id)}"


def port_identity(switch: FGManagedSwitch, port: FGManagedSwitchPort) -> str:
    return f"managed-switch-port:{_identity(switch.owner_vdom or switch.vdom, switch.switch_id, port.port_name)}"


def _vdom(switch: FGManagedSwitch) -> str | None:
    return switch.owner_vdom or switch.vdom


def _finding(
    findings: list[ManagedSwitchTopologyFinding],
    *,
    code: str,
    message: str,
    switch: FGManagedSwitch,
    port: FGManagedSwitchPort,
    field: str,
) -> None:
    findings.append(ManagedSwitchTopologyFinding(
        code=code, message=message, vdom=_vdom(switch), switch_id=switch.switch_id,
        port_name=port.port_name, field=field,
    ))


def _resolve_vlan(
    references: ReferenceIndex,
    interfaces_by_scope_name: dict[tuple[str | None, str], tuple[FGInterface, ...]],
    fortilink_settings: set[tuple[str | None, str]],
    topology_context: TopologyBuildContext,
    *,
    switch: FGManagedSwitch,
    port: FGManagedSwitchPort,
    source_id: str,
    field: str,
    name: str,
    resolution_cache: dict[
        tuple[str | None, str], tuple[str, str | None, int | None, str | None]
    ],
    findings: list[ManagedSwitchTopologyFinding],
) -> ManagedSwitchTopologyEdge:
    scope = _vdom(switch)
    evidence = f"explicit managed-switch port {field} reference"
    cache_key = (scope, name)
    if cache_key not in resolution_cache:
        target_id = None
        fortilink_interface = None
        vlan_id = None
        if scope is None:
            resolution = "Scope not established"
        else:
            resolution, target = resolve_scoped_reference(
                references, kind=ReferenceKind.INTERFACE, vdom=scope, name=name,
            )
            if resolution == "Resolved" and (
                target.vlanid is None and (target.type or "").casefold() != "vlan"
            ):
                resolution, target = "Target is not a VLAN interface", None
            elif resolution == "Resolved":
                parent_name = target.interface
                if not parent_name:
                    resolution, target = "VLAN parent not configured", None
                else:
                    parents = interfaces_by_scope_name.get((scope, parent_name), [])
                    if len(parents) > 1:
                        resolution, target = "Ambiguous FortiLink parent", None
                    elif not parents:
                        resolution, target = "FortiLink parent missing", None
                    else:
                        parent = parents[0]
                        explicitly_bound = (scope, parent_name) in fortilink_settings
                        if (parent.fortilink or "").casefold() == "disable" and explicitly_bound:
                            resolution, target = "Conflicting FortiLink binding", None
                        elif (parent.fortilink or "").casefold() != "enable" and not explicitly_bound:
                            resolution, target = "FortiLink parent not explicitly identified", None
        if resolution == "Resolved":
            target_id = topology_context.interface_identity(target)
            fortilink_interface = target.interface
            vlan_id = target.vlanid
        resolution_cache[cache_key] = (
            resolution, target_id, vlan_id, fortilink_interface
        )
    resolution, target_id, vlan_id, fortilink_interface = resolution_cache[cache_key]
    if resolution != "Resolved":
        _finding(
            findings,
            code="FG-SWITCH-VLAN-REFERENCE-" + resolution.upper().replace(" ", "-").replace("/", "-"),
            message=(f"Managed switch port {switch.switch_id}/{port.port_name} {field} VLAN {name!r} "
                     f"could not be resolved in VDOM {scope!r}: {resolution}."),
            switch=switch, port=port, field=field,
        )
    return ManagedSwitchTopologyEdge(
        source_id=source_id, relationship_type=f"vlan_{field}", configured_name=name,
        target_id=target_id, resolution=resolution, evidence=evidence,
        target_vlan_id=vlan_id, fortilink_interface=fortilink_interface, vdom=scope,
    )


def build_managed_switch_topology(
    config: FortiGateConfig,
    references: ReferenceIndex,
    *,
    topology_context: TopologyBuildContext | None = None,
) -> ManagedSwitchTopology:
    """Resolve configured managed-switch relationships without inferring live links."""
    if not config.switching.managed_switches:
        return ManagedSwitchTopology(ports=(), edges=(), findings=())
    topology_context = topology_context if topology_context is not None else build_topology_context(config)

    findings: list[ManagedSwitchTopologyFinding] = []
    edges: list[ManagedSwitchTopologyEdge] = []
    switch_ports: list[tuple[FGManagedSwitch, FGManagedSwitchPort]] = [
        (switch, port) for switch in config.switching.managed_switches for port in switch.ports
    ]
    switch_identities = {id(switch): switch_identity(switch) for switch in config.switching.managed_switches}
    port_identities = {id(port): port_identity(switch, port) for switch, port in switch_ports}
    interfaces_by_scope_name = topology_context.interfaces_by_scope_name
    fortilink_settings = {(item.vdom, item.fortilink) for item in config.switching.fortilink_settings}
    port_candidates: dict[tuple[str | None, str, str], list[tuple[FGManagedSwitch, FGManagedSwitchPort]]] = defaultdict(list)
    switches_by_scope_name: dict[tuple[str | None, str], list[FGManagedSwitch]] = defaultdict(list)
    switches_by_scope_serial: dict[tuple[str | None, str], list[FGManagedSwitch]] = defaultdict(list)
    ports_by_switch_name: dict[tuple[int, str], list[tuple[FGManagedSwitch, FGManagedSwitchPort]]] = defaultdict(list)
    ports_by_identity: dict[str, list[tuple[FGManagedSwitch, FGManagedSwitchPort]]] = defaultdict(list)
    for switch in config.switching.managed_switches:
        scope = _vdom(switch)
        for name in (switch.name, switch.switch_id):
            if name:
                switches_by_scope_name[(scope, name)].append(switch)
        if switch.sn:
            switches_by_scope_serial[(scope, switch.sn)].append(switch)
        for port in switch.ports:
            port_candidates[(scope, switch.switch_id, port.port_name)].append((switch, port))
            ports_by_switch_name[(id(switch), port.port_name)].append((switch, port))
            ports_by_identity[port_identities[id(port)]].append((switch, port))

    trunk_members: dict[str, list[str]] = defaultdict(list)
    member_trunks: dict[str, list[str]] = defaultdict(list)
    port_edges: list[ManagedSwitchTopologyEdge] = []
    for switch, port in switch_ports:
        scope = _vdom(switch)
        source_id = port_identities[id(port)]
        is_trunk = (port.type or "").casefold() == "trunk"
        if is_trunk:
            if not port.members:
                _finding(findings, code="FG-SWITCH-TRUNK-MEMBERS-UNKNOWN",
                         message=f"Managed-switch trunk {switch.switch_id}/{port.port_name} has no explicit member list.",
                         switch=switch, port=port, field="members")
            for member_name in port.members:
                candidates = port_candidates.get((scope, switch.switch_id, member_name), [])
                if len(candidates) == 1:
                    target_switch, target_port = candidates[0]
                    target_id = port_identities[id(target_port)]
                    if (target_port.type or "").casefold() == "trunk":
                        resolution = "Member is not a physical port"
                        _finding(findings, code="FG-SWITCH-TRUNK-MEMBER-NONPHYSICAL",
                                 message=f"Managed-switch trunk {switch.switch_id}/{port.port_name} member {member_name!r} resolves to another trunk, not a physical port.",
                                 switch=switch, port=port, field="members")
                    else:
                        resolution = "Resolved"
                        trunk_members[source_id].append(target_id)
                        member_trunks[target_id].append(source_id)
                else:
                    target_id = None
                    resolution = "Missing member" if not candidates else "Ambiguous member"
                    _finding(findings, code=f"FG-SWITCH-TRUNK-{resolution.upper().replace(' ', '-')}",
                             message=f"Managed-switch trunk {switch.switch_id}/{port.port_name} member {member_name!r} is {resolution.lower()} in the same switch scope.",
                             switch=switch, port=port, field="members")
                port_edges.append(ManagedSwitchTopologyEdge(
                    source_id=source_id, relationship_type="trunk_member", configured_name=member_name,
                    target_id=target_id, resolution=resolution,
                    evidence="explicit nested managed-switch trunk member list",
                    vdom=scope,
                ))
        if port.trunk and not is_trunk:
            candidates = port_candidates.get((scope, switch.switch_id, port.trunk), [])
            candidates = [(target_switch, target_port) for target_switch, target_port in candidates
                          if (target_port.type or "").casefold() == "trunk"]
            if len(candidates) == 1:
                target_switch, target_port = candidates[0]
                target_id = port_identities[id(target_port)]
                resolution = "Resolved"
                if target_id not in member_trunks[source_id]:
                    member_trunks[source_id].append(target_id)
                if source_id not in trunk_members[target_id]:
                    trunk_members[target_id].append(source_id)
            else:
                target_id = None
                resolution = "Missing trunk" if not candidates else "Ambiguous trunk"
                _finding(findings, code=f"FG-SWITCH-TRUNK-{resolution.upper().replace(' ', '-')}",
                         message=f"Managed-switch port {switch.switch_id}/{port.port_name} trunk reference {port.trunk!r} is {resolution.lower()} in the same switch scope.",
                         switch=switch, port=port, field="trunk")
            port_edges.append(ManagedSwitchTopologyEdge(
                source_id=source_id, relationship_type="trunk_member_of", configured_name=port.trunk,
                target_id=target_id, resolution=resolution,
                evidence="explicit managed-switch port trunk reference",
                vdom=scope,
            ))

    edges.extend(port_edges)

    for member_id, parents in member_trunks.items():
        unique = tuple(dict.fromkeys(parents))
        if len(unique) > 1:
            for source in ports_by_identity.get(member_id, ()):
                switch, port = source
                _finding(findings, code="FG-SWITCH-TRUNK-MEMBER-CONFLICT",
                         message=f"Managed-switch port {switch.switch_id}/{port.port_name} is assigned to multiple configured trunks.",
                         switch=switch, port=port, field="trunk")

    vlan_edges: dict[str, list[ManagedSwitchTopologyEdge]] = defaultdict(list)
    vlan_resolution_cache: dict[
        tuple[str | None, str], tuple[str, str | None, int | None, str | None]
    ] = {}
    for switch, port in switch_ports:
        references_by_field = (
            ("native", (port.vlan,) if port.vlan else ()),
            ("allowed", tuple(port.allowed_vlans)),
            ("untagged", tuple(port.untagged_vlans)),
        )
        for field, names in references_by_field:
            if len(set(names)) != len(names):
                _finding(findings, code="FG-SWITCH-VLAN-DUPLICATE-REFERENCE",
                         message=f"Managed-switch port {switch.switch_id}/{port.port_name} repeats a {field} VLAN reference.",
                         switch=switch, port=port, field=field)
            for name in names:
                edge = _resolve_vlan(references, interfaces_by_scope_name, fortilink_settings,
                                     topology_context, switch=switch, port=port,
                                     source_id=port_identities[id(port)],
                                     field=field, name=name,
                                     resolution_cache=vlan_resolution_cache,
                                     findings=findings)
                vlan_edges[port_identities[id(port)]].append(edge)
                edges.append(edge)

    # A trunk name alone is not MCLAG evidence. Require explicit MCLAG enablement
    # on same-named trunk objects in at least two distinct managed switches.
    mclag_groups: dict[tuple[str | None, str], list[tuple[FGManagedSwitch, FGManagedSwitchPort]]] = defaultdict(list)
    for switch, port in switch_ports:
        if (port.mclag or "").casefold() == "enable":
            if (port.type or "").casefold() != "trunk":
                _finding(findings, code="FG-MCLAG-NONTRUNK-CONFIGURATION",
                         message=f"MCLAG is explicitly enabled on non-trunk managed-switch port {switch.switch_id}/{port.port_name}; review the source syntax.",
                         switch=switch, port=port, field="mclag")
                continue
            mclag_groups[(_vdom(switch), port.port_name)].append((switch, port))
    mclag_peers: dict[str, list[str]] = defaultdict(list)
    for (scope, trunk_name), entries in mclag_groups.items():
        trunks_by_switch: dict[tuple[str | None, str], list[tuple[FGManagedSwitch, FGManagedSwitchPort]]] = defaultdict(list)
        for entry in entries:
            trunks_by_switch[(_vdom(entry[0]), entry[0].switch_id)].append(entry)
        duplicate_switches = [items for items in trunks_by_switch.values() if len(items) > 1]
        if duplicate_switches:
            for switch, port in entries:
                _finding(findings, code="FG-MCLAG-TRUNK-AMBIGUOUS",
                         message=f"The MCLAG trunk group {trunk_name!r} has duplicate local trunk identities on at least one switch in VDOM {scope!r}; peer pairing is unresolved.",
                         switch=switch, port=port, field="mclag")
                edges.append(ManagedSwitchTopologyEdge(
                    source_id=port_identities[id(port)], relationship_type="mclag_peer",
                    configured_name=trunk_name, target_id=None, resolution="Ambiguous MCLAG trunk group",
                    evidence="explicit mclag enable; duplicate same-name local trunks prevent peer pairing",
                    vdom=scope,
                ))
            continue
        unique_switches = set(trunks_by_switch)
        if len(unique_switches) > 2:
            for switch, port in entries:
                _finding(findings, code="FG-MCLAG-PEER-AMBIGUOUS",
                         message=f"MCLAG trunk {trunk_name!r} is explicitly configured on more than two switches in VDOM {scope!r}; no peer pairing was selected.",
                         switch=switch, port=port, field="mclag")
                edges.append(ManagedSwitchTopologyEdge(
                    source_id=port_identities[id(port)], relationship_type="mclag_peer",
                    configured_name=trunk_name, target_id=None, resolution="Peer group exceeds supported size",
                    evidence="Fortinet MCLAG topology supports a pair of peer switches; larger configured group left unresolved",
                    vdom=scope,
                ))
            continue
        if len(unique_switches) < 2:
            switch, port = entries[0]
            _finding(findings, code="FG-MCLAG-PEER-UNVERIFIED",
                     message=f"MCLAG trunk {trunk_name!r} on switch {switch.switch_id} has no second explicitly configured peer trunk in VDOM {scope!r}.",
                     switch=switch, port=port, field="mclag")
            edges.append(ManagedSwitchTopologyEdge(
                source_id=port_identities[id(port)], relationship_type="mclag_peer",
                configured_name=trunk_name, target_id=None, resolution="Peer evidence insufficient",
                evidence="explicit mclag enable on one managed-switch trunk; peer not configured in source",
                vdom=scope,
            ))
            continue
        for switch, port in entries:
            source_id = port_identities[id(port)]
            for peer_switch, peer_port in entries:
                if peer_switch is switch:
                    continue
                target_id = port_identities[id(peer_port)]
                mclag_peers[source_id].append(target_id)
                edges.append(ManagedSwitchTopologyEdge(
                    source_id=source_id, relationship_type="mclag_peer", configured_name=trunk_name,
                    target_id=target_id, resolution="Resolved",
                    evidence="same-named trunk explicitly enables MCLAG on both managed switches",
                    vdom=scope,
                ))

    # Resolve explicit ISL peer metadata, keeping the fact that these FortiOS
    # fields are reported evidence distinct from an asserted operational link.
    for switch, port in switch_ports:
        if not (port.isl_peer_device_name or port.isl_peer_device_sn or port.isl_peer_port_name):
            if port.mclag_icl_port == 1 or "mclag-icl" in (port.lldp_profile or "").casefold():
                _finding(findings, code="FG-MCLAG-ICL-PEER-UNVERIFIED",
                         message=f"Port {switch.switch_id}/{port.port_name} has MCLAG-ICL indication but no explicit peer device and port identity.",
                         switch=switch, port=port, field="mclag-icl-port")
                edges.append(ManagedSwitchTopologyEdge(
                    source_id=port_identities[id(port)], relationship_type="mclag_icl_peer",
                    configured_name=None, target_id=None, resolution="Peer evidence insufficient",
                    evidence="explicit MCLAG-ICL port indication without peer identity",
                    vdom=_vdom(switch),
                ))
            continue
        scope = _vdom(switch)
        if scope is None:
            resolution = "Scope not established"
            peer_switch = None
        else:
            name_candidates = [
                candidate for candidate in switches_by_scope_name.get((scope, port.isl_peer_device_name), ())
                if candidate is not switch
            ] if port.isl_peer_device_name else []
            serial_candidates = [
                candidate for candidate in switches_by_scope_serial.get((scope, port.isl_peer_device_sn), ())
                if candidate is not switch
            ] if port.isl_peer_device_sn else []
            resolution = "Missing peer switch"
            if port.isl_peer_device_name and port.isl_peer_device_sn:
                if name_candidates and serial_candidates:
                    serial_ids = {id(candidate) for candidate in serial_candidates}
                    candidates = [candidate for candidate in name_candidates if id(candidate) in serial_ids]
                    if not candidates:
                        resolution = "Conflicting peer identity"
                elif name_candidates or serial_candidates:
                    candidates = []
                    resolution = "Conflicting peer identity"
                else:
                    candidates = []
            else:
                candidates = name_candidates or serial_candidates
            if len(candidates) == 1:
                peer_switch, resolution = candidates[0], "Switch resolved"
            elif len(candidates) > 1:
                peer_switch = None
                resolution = "Ambiguous peer switch"
            else:
                peer_switch = None
        target_id = None
        peer_port_name = port.isl_peer_port_name
        if peer_switch is not None and peer_port_name:
            peer_ports = ports_by_switch_name.get((id(peer_switch), peer_port_name), [])
            if len(peer_ports) == 1:
                target_id = port_identities[id(peer_ports[0][1])]
                resolution = "Resolved source-reported peer"
            else:
                resolution = "Missing peer port" if not peer_ports else "Ambiguous peer port"
        elif peer_switch is not None:
            target_id = switch_identities[id(peer_switch)]
            resolution = "Switch resolved; peer port not configured"
        if resolution != "Resolved source-reported peer":
            _finding(findings, code="FG-ISL-PEER-" + resolution.upper().replace(" ", "-").replace(";", ""),
                     message=f"ISL peer evidence for {switch.switch_id}/{port.port_name} is incomplete or unresolved: {resolution}.",
                     switch=switch, port=port, field="isl-peer")
        edges.append(ManagedSwitchTopologyEdge(
            source_id=port_identities[id(port)], relationship_type="isl_peer",
            configured_name=peer_port_name or port.isl_peer_device_name or port.isl_peer_device_sn,
            target_id=target_id, resolution=resolution,
            evidence="FortiOS source-reported ISL peer metadata; not proof of an active cable or link",
            vdom=scope,
        ))

    # Explicit FortiGate peer fields can resolve only to a configured interface
    # in the same VDOM. They remain source-reported, not live connectivity.
    for switch, port in switch_ports:
        if not port.fgt_peer_port_name:
            continue
        scope = _vdom(switch)
        status, target = ("Scope not established", None) if scope is None else resolve_scoped_reference(
            references, kind=ReferenceKind.INTERFACE, vdom=scope, name=port.fgt_peer_port_name,
        )
        if status == "Resolved" and port.fgt_peer_device_name:
            status = "Interface resolved; FortiGate peer device identity unverified"
        if status != "Resolved":
            _finding(findings, code="FG-SWITCH-FGT-PEER-" + status.upper().replace(" ", "-"),
                     message=f"FortiGate peer port {port.fgt_peer_port_name!r} for {switch.switch_id}/{port.port_name} is unresolved: {status}.",
                     switch=switch, port=port, field="fgt-peer-port-name")
        edges.append(ManagedSwitchTopologyEdge(
            source_id=port_identities[id(port)], relationship_type="fortigate_peer",
            configured_name=(f"{port.fgt_peer_device_name}:{port.fgt_peer_port_name}"
                             if port.fgt_peer_device_name else port.fgt_peer_port_name),
            target_id=topology_context.interface_identity(target) if target is not None else None,
            resolution=status, evidence="FortiOS source-reported FortiGate peer metadata",
            vdom=scope,
        ))

    findings_by_port: dict[tuple[str | None, str, str], list[str]] = defaultdict(list)
    for finding in findings:
        findings_by_port[(finding.vdom, finding.switch_id, finding.port_name)].append(finding.message)

    port_rows = tuple(
        ManagedSwitchPortTopology(
            identity=port_identities[id(port)], switch_identity=switch_identities[id(switch)],
            vdom=_vdom(switch), switch_id=switch.switch_id, switch_name=switch.name,
            port_name=port.port_name, port_type=port.type,
            trunk_members=tuple(dict.fromkeys(trunk_members.get(port_identities[id(port)], ()))),
            trunk_member_of=tuple(dict.fromkeys(member_trunks.get(port_identities[id(port)], ()))),
            vlan_relationships=tuple(vlan_edges.get(port_identities[id(port)], ())),
            mclag_peer_ids=tuple(dict.fromkeys(mclag_peers.get(port_identities[id(port)], ()))),
            issues=tuple(dict.fromkeys(findings_by_port.get(
                (_vdom(switch), switch.switch_id, port.port_name), (),
            ))),
        )
        for switch, port in switch_ports
    )
    return ManagedSwitchTopology(
        ports=port_rows, edges=tuple(edges), findings=tuple(findings),
    )
