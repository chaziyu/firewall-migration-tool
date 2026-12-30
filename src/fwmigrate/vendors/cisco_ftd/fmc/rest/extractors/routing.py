"""Static route, virtual router, PBR, ECMP, and SLA monitor extractors for Cisco FMC."""

from __future__ import annotations

from fwmigrate.sanitization.secret_redaction import sanitize_source_attributes

from ....model import (
    CiscoFTDECMPZone,
    CiscoFTDPolicyBasedRoute,
    CiscoFTDReference,
    CiscoFTDRoute,
    CiscoFTDSLAMonitor,
    CiscoFTDVirtualRouter,
)
from .context_imports import FMCParsingContext, items_of, ref_field, reference, refs, refs_field


def _adapt_static_route(
    ctx: FMCParsingContext,
    item: dict,
    index: int,
    *,
    device_id: str,
    device_name: str | None,
    collection_family: str,
    source_path: str,
    parent_keys: tuple[str, ...] = (),
    virtual_router_id: str | None = None,
    virtual_router_name: str | None = None,
) -> CiscoFTDRoute:
    gateway = item.get("gateway") if item.get("gateway") is not None else item.get("gatewayAddress")
    if isinstance(gateway, dict) and "object" in gateway:
        gateway_ref = reference(gateway["object"])
    elif isinstance(gateway, dict) and "literal" in gateway:
        literal = gateway["literal"]
        gateway_ref = CiscoFTDReference(
            value=literal.get("value") if isinstance(literal, dict) else literal,
            source_type="literal",
        )
    elif gateway is not None:
        gateway_ref = CiscoFTDReference(value=gateway, source_type="literal")
    else:
        gateway_ref = None

    tracking = item.get("routeTracking") if "routeTracking" in item else None
    tracking_ref = (
        tracking.get("slaMonitor")
        if isinstance(tracking, dict) and "slaMonitor" in tracking
        else tracking
        if isinstance(tracking, dict) and any(k in tracking for k in ("id", "name"))
        else item.get("slaMonitor")
    )
    destination = next((item[key] for key in ("network", "destination") if item.get(key) is not None), None)
    destination_ref = (
        reference(destination)
        if isinstance(destination, dict)
        else CiscoFTDReference(value=destination, source_type="literal")
        if destination is not None
        else None
    )
    explicit = [
        field
        for field, present in (
            ("interface", "interfaceName" in item or "interface" in item),
            ("destination", destination is not None),
            ("selected_networks", "selectedNetworks" in item),
            ("gateway", "gateway" in item or "gatewayAddress" in item),
            ("address_family", "addressFamily" in item),
            ("metric", "metricValue" in item or "metric" in item),
            ("sla_monitor", tracking_ref is not None),
            ("route_tracking", "routeTracking" in item),
            ("tunneled", "isTunneled" in item),
        )
        if present
    ]
    attributes = {
        "device_id": device_id,
        "device_name": device_name,
        "domain_id": ctx.domain_id,
        "collection_address_family": collection_family,
    }
    if virtual_router_id is not None:
        attributes.update(virtual_router_id=virtual_router_id, virtual_router_name=virtual_router_name)
    return ctx.record(
        item,
        index,
        CiscoFTDRoute,
        source_path=source_path,
        parent_keys=parent_keys,
        device_id=device_id,
        interface=reference(item.get("interfaceName") or item.get("interface"))
        if item.get("interfaceName") or item.get("interface")
        else None,
        destination=destination_ref,
        selected_networks=refs(item["selectedNetworks"]) if isinstance(item.get("selectedNetworks"), list) else None,
        gateway=gateway_ref,
        address_family=item.get("addressFamily"),
        metric=item.get("metricValue", item.get("metric")),
        virtual_router=virtual_router_name,
        virtual_router_ref=reference({"id": virtual_router_id, "name": virtual_router_name})
        if virtual_router_id is not None
        else None,
        sla_monitor=reference(tracking_ref) if tracking_ref is not None else None,
        route_tracking=sanitize_source_attributes(tracking) if "routeTracking" in item else None,
        tunneled=item.get("isTunneled") if "isTunneled" in item else None,
        explicit_fields=explicit,
        source_attributes=attributes,
    )


def extract_routing(ctx: FMCParsingContext) -> dict[str, list]:
    routes: list = []
    policy_based_routes: list = []
    ecmp_zones: list = []
    virtual_routers: list = []
    sla_monitors: list = list(ctx.object_records("slamonitors", CiscoFTDSLAMonitor))

    for device in items_of(ctx.payload.get("devices")):
        device_id = str(device.get("id") or "")
        device_name = str(device["name"]) if device.get("name") is not None else None
        resources = device.get("resources") if isinstance(device.get("resources"), dict) else {}

        vr_route_ids: set[str] = set()
        vr_pbr_ids: set[str] = set()
        vr_ecmp_ids: set[str] = set()

        for vr in items_of(resources.get("virtual_routers")):
            vr_id = str(vr.get("id") or "")
            vr_name = str(vr["name"]) if vr.get("name") is not None else None
            vr_resources = vr.get("resources") if isinstance(vr.get("resources"), dict) else {}
            virtual_routers.append(
                ctx.record(
                    vr,
                    1,
                    CiscoFTDVirtualRouter,
                    source_path="devices/resources/virtual_routers",
                    parent_keys=(device_id,) if device_id else (),
                    interfaces=refs_field(vr, "interfaces", "interfaceNames"),
                    device_id=device_id,
                    source_attributes={
                        "device_id": device_id,
                        "device_name": device_name,
                        "virtual_router_id": vr_id,
                        "virtual_router_name": vr_name,
                    },
                )
            )
            for key in ("ipv4_static_routes", "ipv6_static_routes", "pbr_policies", "ecmp_zones"):
                items = items_of(vr_resources.get(key))
                if key in {"ipv4_static_routes", "ipv6_static_routes"}:
                    family = "IPv6" if key == "ipv6_static_routes" else "IPv4"
                    for index, item in enumerate(items, 1):
                        if item.get("id") is not None:
                            vr_route_ids.add(str(item["id"]))
                        routes.append(
                            _adapt_static_route(
                                ctx,
                                item,
                                index,
                                device_id=device_id,
                                device_name=device_name,
                                collection_family=family,
                                source_path=f"devices/resources/virtual_routers/resources/{key}",
                                parent_keys=tuple(value for value in (device_id, vr_id) if value),
                                virtual_router_id=vr_id,
                                virtual_router_name=vr_name,
                            )
                        )
                elif key == "pbr_policies":
                    for index, item in enumerate(items, 1):
                        if item.get("id") is not None:
                            vr_pbr_ids.add(str(item["id"]))
                        policy_based_routes.append(
                            ctx.record(
                                item,
                                index,
                                CiscoFTDPolicyBasedRoute,
                                source_path="devices/resources/virtual_routers/resources/pbr_policies",
                                parent_keys=tuple(value for value in (device_id, vr_id) if value),
                                virtual_router=reference({"id": vr_id, "name": vr_name}),
                                ingress_interface=ref_field(item, "ingressInterface", "ingress_interface", "sourceInterface"),
                                egress_interface=ref_field(item, "egressInterface", "egress_interface"),
                                path_interface=ref_field(item, "pathInterface", "path_interface", "interface"),
                                networks=refs_field(
                                    item, "networks", "networkObjects", "sourceNetworks", "destinationNetworks"
                                ),
                                sla_monitor=ref_field(item, "slaMonitor", "sla_monitor"),
                                position=item.get("position", item.get("order")),
                                device_id=device_id,
                                source_attributes={
                                    "device_id": device_id,
                                    "device_name": device_name,
                                    "virtual_router_id": vr_id,
                                    "virtual_router_name": vr_name,
                                },
                            )
                        )
                else:
                    for index, item in enumerate(items, 1):
                        if item.get("id") is not None:
                            vr_ecmp_ids.add(str(item["id"]))
                        ecmp_zones.append(
                            ctx.record(
                                item,
                                index,
                                CiscoFTDECMPZone,
                                source_path="devices/resources/virtual_routers/resources/ecmp_zones",
                                parent_keys=tuple(value for value in (device_id, vr_id) if value),
                                interfaces=refs_field(item, "interfaces", "members"),
                                device_id=device_id,
                                source_attributes={
                                    "device_id": device_id,
                                    "device_name": device_name,
                                    "virtual_router_id": vr_id,
                                    "virtual_router_name": vr_name,
                                },
                            )
                        )

        ipv4_key = "ipv4_static_routes" if "ipv4_static_routes" in resources else "static_routes"
        route_families = (
            ("IPv4", ipv4_key, resources.get(ipv4_key, [])),
            ("IPv6", "ipv6_static_routes", resources.get("ipv6_static_routes", [])),
        )
        for family, source_key, family_items in route_families:
            routes.extend(
                _adapt_static_route(
                    ctx,
                    item,
                    index,
                    device_id=device_id,
                    device_name=device_name,
                    collection_family=family,
                    source_path=f"devices/resources/{source_key}",
                    parent_keys=(device_id,) if device_id else (),
                )
                for index, item in enumerate(items_of(family_items), 1)
                if item.get("id") is None or str(item["id"]) not in vr_route_ids
            )

        for key, cls, target, seen_ids in (
            ("pbr_policies", CiscoFTDPolicyBasedRoute, policy_based_routes, vr_pbr_ids),
            ("ecmp_zones", CiscoFTDECMPZone, ecmp_zones, vr_ecmp_ids),
            ("sla_monitors", CiscoFTDSLAMonitor, sla_monitors, set()),
        ):
            for index, item in enumerate(items_of(resources.get(key)), 1):
                if item.get("id") is not None and str(item["id"]) in seen_ids:
                    continue
                values = {
                    "device_id": device_id,
                    "source_attributes": {"device_id": device_id, "device_name": device_name, "domain_id": ctx.domain_id},
                }
                if cls is CiscoFTDPolicyBasedRoute:
                    values.update(
                        ingress_interface=ref_field(item, "ingressInterface", "ingress_interface", "sourceInterface"),
                        egress_interface=ref_field(item, "egressInterface", "egress_interface"),
                        path_interface=ref_field(item, "pathInterface", "path_interface", "interface"),
                        networks=refs_field(
                            item, "networks", "networkObjects", "sourceNetworks", "destinationNetworks"
                        ),
                        sla_monitor=ref_field(item, "slaMonitor", "sla_monitor"),
                        position=item.get("position", item.get("order")),
                    )
                elif cls is CiscoFTDECMPZone:
                    values["interfaces"] = refs_field(item, "interfaces", "members")
                target.append(ctx.record(
                    item,
                    index,
                    cls,
                    source_path=f"devices/resources/{key}",
                    parent_keys=(device_id,) if device_id else (),
                    **values,
                ))

    return {
        "routes": routes,
        "virtual_routers": virtual_routers,
        "policy_based_routes": policy_based_routes,
        "ecmp_zones": ecmp_zones,
        "sla_monitors": sla_monitors,
    }
