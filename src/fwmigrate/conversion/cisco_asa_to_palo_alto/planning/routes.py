"""Cisco ASA Static Routes -> PAN-OS 11.1 Virtual Router static-route."""

from __future__ import annotations

from dataclasses import dataclass, field
from ipaddress import ip_network
from typing import Any

from ..models import MigrationDecision, PlannedItem, PlanningStatus, TargetAction, ValidationStatus, stable_id
from ..options import ASAPAMigrationOptions
from ..semantics.address_space import AddressSpace
from .source_scope import ScopedASAConfig
from .topology import TopologyPlanResult


@dataclass(frozen=True, slots=True)
class PANRouteEntry:
    item_id: str
    address_family: str
    destination: AddressSpace
    prefix_len: int
    gateway: str | None
    target_interface: str | None
    target_zone: str | None
    distance: int
    is_blocked: bool


@dataclass
class RoutePlanResult:
    items: list[PlannedItem] = field(default_factory=list)
    decisions: list[MigrationDecision] = field(default_factory=list)
    entries: list[PANRouteEntry] = field(default_factory=list)
    has_dynamic_routing: bool = False


def plan_routes(
    scoped: ScopedASAConfig,
    derived: Any,
    topology: TopologyPlanResult,
    options: ASAPAMigrationOptions,
) -> RoutePlanResult:
    result = RoutePlanResult()
    ctx = scoped.scope.selected_context
    if scoped.dynamic_routing:
        result.has_dynamic_routing = True
        result.decisions.append(
            MigrationDecision(
                decision_id=stable_id("dec", "pan-dynroute", ctx),
                code="UNKNOWN_ROUTE_STATE", severity="warning", source_context=ctx,
                source_reference="dynamic_routing",
                reason="Source ASA uses dynamic routing; static routes are incomplete.",
                required_action="Configure dynamic routing or verify static VR topology.",
            )
        )

    derived_routes = [r for r in (getattr(getattr(derived, "routes", None), "routes", ()) or ()) if r.source_context == ctx]
    for idx, rview in enumerate(derived_routes, start=1):
        iid = stable_id("pan_rt", ctx, idx, rview.normalized_destination)
        reasons = list(getattr(rview, "issues", ()) or ())
        if rview.track_id is not None:
            reasons.append(f"SLA-tracked route (track {rview.track_id}) requires manual PAN-OS path monitoring.")
        if getattr(rview, "tunneled", False):
            reasons.append("ASA 'tunneled' route requires manual VPN route verification.")
        binding = topology.bindings_by_nameif.get(rview.interface or "") or topology.bindings_by_hw.get(rview.interface or "")
        if binding is None:
            reasons.append(f"Route interface '{rview.interface or 'none'}' is unmapped.")
        if not rview.normalized_destination:
            reasons.append("Route destination cannot be normalized.")

        asa_ad = int(rview.effective_administrative_distance)
        pan_ad: int | None = None
        ad_err: str | None = None
        if asa_ad == 1:
            pan_ad = 10
        elif 10 <= asa_ad <= 240:
            pan_ad = asa_ad
        else:
            ad_err = (
                f"ASA administrative distance {asa_ad} is outside PAN-OS 11.1 admin-dist range (10-240); "
                "review floating static route preference."
            )
            reasons.append(ad_err)

        dest_sp = AddressSpace.unknown()
        plen = 0
        if rview.normalized_destination:
            try:
                net = ip_network(rview.normalized_destination, strict=False)
                dest_sp = AddressSpace.from_cidr(str(net))
                plen = net.prefixlen
            except ValueError:
                pass

        if reasons:
            msg = "; ".join(dict.fromkeys(reasons))
            dec_code = "UNSUPPORTED_SOURCE_FEATURE" if ad_err and len(reasons) == 1 else "UNKNOWN_ROUTE_STATE"
            if ad_err:
                result.decisions.append(
                    MigrationDecision(
                        decision_id=stable_id("dec", "pan-rt-ad", iid),
                        code="UNSUPPORTED_SOURCE_FEATURE",
                        severity="blocker",
                        source_context=ctx,
                        source_reference=f"{rview.normalized_destination} via {rview.interface}",
                        affected_items=(iid,),
                        reason=ad_err,
                        required_action="Map floating static route administrative distance into PAN-OS 10-240 range manually.",
                    )
                )
            result.items.append(
                PlannedItem(
                    item_id=iid, family="static_route", section="static-route",
                    source_references=(f"{rview.normalized_destination} via {rview.interface}",),
                    source_context=ctx, target_name=f"asa_route_{idx}", target_vsys=options.target_vsys,
                    planning_status=PlanningStatus.MANUAL_REQUIRED, target_action=TargetAction.NONE,
                    validation_status=ValidationStatus.BLOCKED, decision_codes=(dec_code,), reasons=(msg,),
                )
            )
            result.entries.append(PANRouteEntry(iid, rview.address_family, dest_sp, plen, rview.gateway, None, None, asa_ad, True))
            continue

        assert binding is not None and rview.normalized_destination and pan_ad is not None
        rname = f"asa_rt_{idx}"
        vr_prefix = ("network", "virtual-router", options.virtual_router, "routing-table", "ip" if rview.address_family == "ipv4" else "ipv6", "static-route", rname)
        paths: list[tuple[str, ...]] = [
            (*vr_prefix, "destination", rview.normalized_destination),
            (*vr_prefix, "interface", binding.target_interface),
            (*vr_prefix, "admin-dist", str(pan_ad)),
        ]
        if rview.gateway:
            paths.append((*vr_prefix, "nexthop", "ip-address", rview.gateway))

        result.items.append(
            PlannedItem(
                item_id=iid, family="static_route", section="static-route",
                source_references=(f"{rview.normalized_destination} via {rview.interface}",),
                source_context=ctx, target_name=rname, target_vsys=options.target_vsys,
                set_paths=tuple(paths),
                canonical_fields=(("destination", rview.normalized_destination), ("interface", binding.target_interface), ("admin-dist", str(pan_ad))),
                planning_status=PlanningStatus.SUPPORTED, target_action=TargetAction.CREATE,
                validation_status=ValidationStatus.VERIFIED, dependencies=(binding.item_id,), source_order=idx,
            )
        )
        result.entries.append(
            PANRouteEntry(iid, rview.address_family, dest_sp, plen, rview.gateway, binding.target_interface, binding.target_zone, asa_ad, False)
        )

    return result
