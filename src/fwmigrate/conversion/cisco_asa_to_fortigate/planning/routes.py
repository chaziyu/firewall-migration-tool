"""Cisco ASA Static Route planning for FortiOS 7.4.6."""

from __future__ import annotations

from dataclasses import dataclass, field
from ipaddress import ip_address, ip_network
from typing import Any

from ..models import MigrationDecision, PlannedItem, PlanningStatus, TargetAction, ValidationStatus, stable_id
from ..options import ASAFGMigrationOptions
from ..semantics.address_space import AddressSpace
from .source_scope import ScopedASAConfig
from .topology import TopologyPlanResult


@dataclass(frozen=True, slots=True)
class PlannedRouteEntry:
    item_id: str
    source_context: str | None
    address_family: str
    destination: AddressSpace
    prefix_len: int
    gateway: str | None
    source_interface: str | None
    target_interface: str | None
    target_policy_interface: str | None
    distance: int
    is_blocked: bool
    is_tunnel_route: bool = False
    vpn_tunnel_name: str | None = None


@dataclass
class RoutePlanResult:
    items: list[PlannedItem] = field(default_factory=list)
    decisions: list[MigrationDecision] = field(default_factory=list)
    entries: list[PlannedRouteEntry] = field(default_factory=list)
    has_dynamic_routing: bool = False
    dynamic_routing_protocols: tuple[str, ...] = ()


def plan_routes(
    scoped: ScopedASAConfig,
    derived: Any,
    topology: TopologyPlanResult,
    options: ASAFGMigrationOptions,
) -> RoutePlanResult:
    """Consume ASADerivedViews.routes.routes and plan FortiOS static routes."""
    result = RoutePlanResult()
    ctx = scoped.scope.selected_context

    # Detect dynamic routing uncertainty in this context
    dyn_items = list(getattr(scoped, "dynamic_routing", ()) or ())
    if dyn_items:
        result.has_dynamic_routing = True
        result.dynamic_routing_protocols = tuple(
            sorted({str(getattr(d, "name", None) or getattr(d, "protocol", None) or "dynamic") for d in dyn_items})
        )
        result.decisions.append(
            MigrationDecision(
                decision_id=stable_id("dec", "dyn-route", ctx),
                code="UNKNOWN_ROUTE_STATE",
                severity="warning",
                source_context=ctx,
                source_reference="dynamic_routing",
                reason=f"Source ASA uses dynamic routing ({', '.join(result.dynamic_routing_protocols)}); static config is not the full runtime FIB.",
                required_action="Verify dynamic routes or provide runtime routing table before egress/deployment.",
            )
        )

    derived_routes = tuple(getattr(getattr(derived, "routes", None), "routes", ()) or ())
    scoped_routes = [r for r in derived_routes if r.source_context == ctx]

    # Fallback if derived routes wasn't populated (e.g., synthetic unit test)
    if not scoped_routes and scoped.static_routes:
        from types import SimpleNamespace

        for sr in scoped.static_routes:
            try:
                net = (
                    ip_network(f"{sr.destination}/{sr.mask}", strict=False)
                    if sr.address_family == "ipv4"
                    else ip_network(sr.destination, strict=False)
                )
                norm = str(net)
            except ValueError:
                norm = None
            scoped_routes.append(
                SimpleNamespace(
                    source_context=ctx,
                    source_route=sr,
                    address_family=sr.address_family,
                    normalized_destination=norm,
                    interface=sr.interface,
                    gateway=sr.gateway,
                    effective_administrative_distance=sr.administrative_distance if sr.administrative_distance is not None else 1,
                    track_id=sr.track_id,
                    resolved_track=None,
                    resolved_sla=None,
                    tunneled=sr.tunneled,
                    issues=(),
                )
            )

    for seq_idx, rview in enumerate(scoped_routes, start=1):
        item_id = stable_id("route", ctx, seq_idx, rview.normalized_destination, rview.interface, rview.gateway)
        block_reasons: list[str] = list(getattr(rview, "issues", ()) or ())
        status_plan = PlanningStatus.SUPPORTED
        decision_code = "UNKNOWN_ROUTE_STATE"

        if rview.track_id is not None:
            status_plan = PlanningStatus.MANUAL_REQUIRED
            block_reasons.append(f"Static route uses SLA track {rview.track_id}; FortiOS link-monitor/SLA requires manual planning.")
        if getattr(rview, "tunneled", False):
            status_plan = PlanningStatus.MANUAL_REQUIRED
            block_reasons.append("ASA 'tunneled' default route option requires explicit VPN tunnel route verification.")
        if getattr(rview.source_route, "routing_context", None) or getattr(rview.source_route, "vrf", None):
            status_plan = PlanningStatus.MANUAL_REQUIRED
            block_reasons.append("Non-default routing context/VRF requires explicit target VRF verification.")

        binding = topology.bindings_by_nameif.get(rview.interface or "") or topology.bindings_by_hw.get(rview.interface or "")
        if not rview.interface or binding is None:
            status_plan = PlanningStatus.MANUAL_REQUIRED
            decision_code = "MISSING_INTERFACE_MAPPING"
            block_reasons.append(f"Route interface '{rview.interface or 'none'}' has no mapped target FortiGate interface.")

        if not rview.normalized_destination:
            status_plan = PlanningStatus.UNSUPPORTED
            block_reasons.append("Route destination cannot be normalized.")

        # Next-hop validation
        if rview.gateway and binding and binding.connected_network and rview.address_family == "ipv4":
            try:
                gw_ip = ip_address(rview.gateway)
                if binding.connected_network.contains_ip(str(gw_ip)).value == "false":
                    block_reasons.append(
                        f"Next-hop '{rview.gateway}' is not within mapped interface '{binding.target_interface}' connected subnet."
                    )
                    status_plan = PlanningStatus.MANUAL_REQUIRED
            except ValueError:
                block_reasons.append(f"Malformed route gateway '{rview.gateway}'.")
                status_plan = PlanningStatus.UNSUPPORTED

        dest_space = AddressSpace.unknown()
        prefix_len = 0
        net_obj = None
        if rview.normalized_destination:
            try:
                net_obj = ip_network(rview.normalized_destination, strict=False)
                dest_space = AddressSpace.from_cidr(str(net_obj))
                prefix_len = net_obj.prefixlen
            except ValueError:
                pass

        if block_reasons:
            reason = "; ".join(dict.fromkeys(block_reasons))
            item = PlannedItem(
                item_id=item_id,
                family="static_route",
                section="router static",
                source_references=(f"{rview.normalized_destination or '?'} via {rview.interface or '?'}",),
                source_context=ctx,
                target_name=str(seq_idx),
                target_vdom=options.target_vdom,
                planning_status=status_plan,
                target_action=TargetAction.NONE,
                validation_status=ValidationStatus.BLOCKED,
                dependencies=(binding.item_id,) if binding else (),
                decision_codes=(decision_code,),
                reasons=(reason,),
                source_order=seq_idx,
            )
            result.items.append(item)
            result.decisions.append(
                MigrationDecision(
                    decision_id=stable_id("dec", "route", ctx, seq_idx),
                    code=decision_code,
                    severity="blocker",
                    source_context=ctx,
                    source_reference=item.source_references[0],
                    affected_items=(item_id,),
                    reason=reason,
                    required_action="Resolve interface mapping, SLA tracking, or next-hop reachability manually.",
                )
            )
            result.entries.append(
                PlannedRouteEntry(
                    item_id=item_id,
                    source_context=ctx,
                    address_family=rview.address_family,
                    destination=dest_space,
                    prefix_len=prefix_len,
                    gateway=rview.gateway,
                    source_interface=rview.interface,
                    target_interface=binding.target_interface if binding else None,
                    target_policy_interface=binding.target_policy_interface if binding else None,
                    distance=rview.effective_administrative_distance,
                    is_blocked=True,
                )
            )
            continue

        assert net_obj is not None and binding is not None
        settings: list[tuple[str, tuple[str, ...]]] = []
        if rview.address_family == "ipv6":
            section = "router static6"
            settings.append(("dst", (str(net_obj),)))
        else:
            section = "router static"
            settings.append(("dst", (str(net_obj.network_address), str(net_obj.netmask))))
        if rview.gateway:
            settings.append(("gateway", (rview.gateway,)))
        settings.append(("device", (binding.target_interface,)))
        if rview.effective_administrative_distance != 10:
            settings.append(("distance", (str(rview.effective_administrative_distance),)))
        if binding.is_shutdown:
            settings.append(("status", ("disable",)))

        item = PlannedItem(
            item_id=item_id,
            family="static_route",
            section=section,
            source_references=(f"{net_obj} via {rview.interface}",),
            source_context=ctx,
            target_name=str(seq_idx),
            target_vdom=options.target_vdom,
            settings=tuple(settings),
            planning_status=PlanningStatus.SUPPORTED,
            target_action=TargetAction.CREATE,
            validation_status=ValidationStatus.VERIFIED,
            dependencies=(binding.item_id,),
            source_order=seq_idx,
        )
        result.items.append(item)
        result.entries.append(
            PlannedRouteEntry(
                item_id=item_id,
                source_context=ctx,
                address_family=rview.address_family,
                destination=dest_space,
                prefix_len=prefix_len,
                gateway=rview.gateway,
                source_interface=rview.interface,
                target_interface=binding.target_interface,
                target_policy_interface=binding.target_policy_interface,
                distance=rview.effective_administrative_distance,
                is_blocked=False,
            )
        )

    return result
