"""Shared FortiGate SD-WAN and network reporting projections."""

from __future__ import annotations

from ..model.network.sdwan import FGSDWANHealthCheck, FGSDWANMember, FGSDWANService, FGSDWANSettings
from ..relationships.topology.context import TopologyBuildContext
from ..relationships.topology.sdwan import (
    SDWANSettingsIndex,
    build_sdwan_settings_index,
    resolve_sdwan_member_zone,
)


def _sdwan_index(
    sdwan: FGSDWANSettings,
    topology_context: TopologyBuildContext | None,
) -> SDWANSettingsIndex:
    if topology_context is not None:
        return topology_context.sdwan_index(sdwan)
    return build_sdwan_settings_index(sdwan)


def sdwan_rule_values(
    sdwan: FGSDWANSettings,
    rule: FGSDWANService,
    order: int,
    version: str | None,
    *,
    topology_context: TopologyBuildContext | None = None,
) -> dict:
    """Shared configured intent; never infer live selection or load balance."""
    mode = rule.mode
    origin = "Explicit" if mode is not None else "Not reported"
    # A documented default is a candidate, not evidence of live configuration.
    raw_keys = {key.replace("-", "_") for key in rule.raw_extra}
    explicit = {key.replace("-", "_") for key in rule.explicit_fields}
    if (
        mode is None
        and "mode" not in explicit
        and not any(key == "mode" or key.endswith("_mode") for key in raw_keys)
        and version in {"7.4.6", "7.6.3"}
    ):
        mode, origin = "manual", "Documented default"
    strategy = (
        {
            "manual": "Manual",
            "priority": "Best Quality",
            "sla": "Lowest Cost (SLA)",
            "load-balance": "Maximize Bandwidth (legacy)",
        }.get(mode, mode)
        if mode
        else None
    )
    return {
        "source_order": order,
        "steering_strategy": strategy,
        "mode_origin": origin,
        "mode_reference": (
            f"https://docs.fortinet.com/document/fortigate/{version}/cli-reference/838040159/config-system-sdwan"
            if origin == "Documented default"
            else None
        ),
        "resolved_members": sdwan_member_labels(
            sdwan,
            rule.priority_members,
            index=_sdwan_index(sdwan, topology_context),
        ),
        "load_balance": rule.load_balance,
    }


def sdwan_member_labels(
    sdwan: FGSDWANSettings,
    member_ids: list[int] | None,
    *,
    index: SDWANSettingsIndex | None = None,
) -> list[str]:
    settings_index = index if index is not None else build_sdwan_settings_index(sdwan)
    result = []
    for seq in member_ids or ():
        matches = settings_index.members_by_id.get(seq, ())
        if len(matches) == 1 and matches[0].interface:
            result.append(f"{matches[0].interface} (#{seq})")
        else:
            status = "ambiguous" if len(matches) > 1 else "unresolved"
            result.append(f"#{seq} ({status})")
    return result


def sdwan_health_values(
    sdwan: FGSDWANSettings,
    health: FGSDWANHealthCheck,
    *,
    topology_context: TopologyBuildContext | None = None,
) -> dict:
    settings_index = _sdwan_index(sdwan, topology_context)
    # A health check with multiple targets cannot be represented by target #1.
    target = health.sla[0] if len(health.sla) == 1 else None
    return {
        "resolved_members": (
            sdwan_member_labels(sdwan, health.members, index=settings_index)
            if health.members and health.members != [0]
            else []
        ),
        "latency": (
            health.latency_threshold
            if health.latency_threshold is not None
            else target.latency_threshold
            if target
            else None
        ),
        "jitter": (
            health.jitter_threshold
            if health.jitter_threshold is not None
            else target.jitter_threshold
            if target
            else None
        ),
        "packetloss": (
            health.packetloss_threshold
            if health.packetloss_threshold is not None
            else target.packetloss_threshold
            if target
            else None
        ),
        "sla_target_count": len(health.sla),
    }


def sdwan_member_values(
    config,
    topology,
    sdwan: FGSDWANSettings,
    member: FGSDWANMember,
    *,
    topology_context: TopologyBuildContext | None = None,
) -> dict:
    """Resolve exact same-VDOM interface and VPN ancestry without guessing by name."""
    scope = sdwan.vdom
    if topology_context is None:
        interfaces = [
            item
            for item in config.network.interfaces
            if scope is not None and item.vdom == scope and item.name == member.interface
        ]
        tops = [
            item
            for item in topology.interfaces
            if scope is not None and item.vdom == scope and item.name == member.interface
        ]
        vpns = [
            item
            for item in topology.vpns
            if scope is not None and item.vdom == scope and item.name == member.interface
        ]
    else:
        key = (scope, member.interface or "")
        interfaces = topology_context.interfaces_by_scope_name.get(key, ()) if scope is not None else ()
        tops = topology_context.interface_topology_by_scope_name.get(key, ()) if scope is not None else ()
        vpns = topology_context.vpn_topology_by_scope_name.get(key, ()) if scope is not None else ()
    interface = interfaces[0] if len(interfaces) == 1 else None
    top = tops[0] if len(tops) == 1 else None
    vpn = vpns[0] if len(vpns) == 1 else None
    ambiguous = len(interfaces) > 1 or len(tops) > 1 or len(vpns) > 1
    zone, resolution = resolve_sdwan_member_zone(
        sdwan,
        member,
        index=_sdwan_index(sdwan, topology_context),
    )
    return {
        "effective_zone": zone if resolution in {"Default", "Explicit"} else None,
        "zone_resolution": resolution,
        "interface_resolution": "Ambiguous" if ambiguous else "Resolved" if interface or vpn else "Unresolved",
        "link_type": None if ambiguous else "IPsec" if vpn else top.kind if top else interface.type if interface else None,
        "addressing_mode": interface.mode if interface and not ambiguous else None,
        "interface_alias": interface.alias if interface and not ambiguous else None,
        "estimated_upstream_bandwidth": interface.estimated_upstream_bandwidth if interface and not ambiguous else None,
        "estimated_downstream_bandwidth": interface.estimated_downstream_bandwidth if interface and not ambiguous else None,
        "vpn_underlay": vpn.attached_interface if vpn and not ambiguous else None,
        "physical_interfaces": list((vpn or top).physical_interfaces) if (vpn or top) and not ambiguous else [],
        "aggregate": (vpn or top).aggregate if (vpn or top) and not ambiguous else None,
    }
