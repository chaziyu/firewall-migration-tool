from __future__ import annotations

from ipaddress import ip_network
from typing import Any, Literal

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGStaticRoute(FGScopedSourceModel):
    # Identity / context
    seq_num: int | None = None
    vdom: str | None = "root"
    address_family: Literal["ipv4", "ipv6"] = "ipv4"

    # Destination
    dst: str | None = None
    dstaddr: str | None = None

    # Forwarding path
    device: str | None = None
    gateway: str | None = None
    dynamic_gateway: str | None = None

    # Special forwarding behavior
    blackhole: str | None = None

    # Route preference
    distance: int | None = None
    priority: int | None = None

    # Routing context
    vrf: int | None = None
    sdwan_zone: list[str] = Field(default_factory=list)

    # Optional source-specific routing
    src: str | None = None
    preferred_source: str | None = None

    # State / metadata
    status: str | None = None
    comment: str | None = None


def route_has_internet_service(route: FGStaticRoute) -> bool:
    return any("internet-service" in str(key).replace("_", "-") for key in route.raw_extra)


def static_route_zones(route: FGStaticRoute, config) -> list[str]:
    if route.sdwan_zone:
        return list(route.sdwan_zone)
    if not route.device:
        return []
    if route.device in {"virtual-wan-link", "sdwan"}:
        return ["virtual-wan-link"]
    for sdwan in config.network.sdwan_settings:
        if (sdwan.vdom or "root") == (route.vdom or "root"):
            if any(member.zone == route.device for member in sdwan.members):
                return [route.device]
    return []


def static_route_preference(route: FGStaticRoute, zones: list[str]) -> tuple[int, int]:
    return (
        route.distance if route.distance is not None else (1 if zones else 10),
        route.priority if route.priority is not None else (1024 if route.address_family == "ipv6" else 0),
    )


def static_route_network(route: FGStaticRoute):
    """Configured prefix or FortiOS default; never substitute for another selector."""
    if route.dstaddr or route_has_internet_service(route):
        return None
    raw = route.dst
    if not raw:
        return ip_network("::/0" if route.address_family == "ipv6" else "0.0.0.0/0")
    try:
        parts = raw.strip().split()
        network = ip_network("/".join(parts), strict=False)
        return network if network.version == (6 if route.address_family == "ipv6" else 4) else None
    except ValueError:
        return None


def static_route_report_values(route: FGStaticRoute, config) -> dict[str, Any]:
    """Effective configured values, not evidence of route installation."""
    zones = static_route_zones(route, config)
    distance, priority = static_route_preference(route, zones)
    network = static_route_network(route)
    if route_has_internet_service(route):
        destination, origin = "Internet Service", "Internet Service selector"
    elif route.dstaddr:
        destination, origin = route.dstaddr, "Address object"
    elif network is not None:
        destination, origin = str(network), "Explicit" if route.dst else "FortiOS default"
    else:
        destination, origin = route.dst, "Unresolved"
    if (route.blackhole or "").lower() == "enable":
        device, gateway = "Blackhole", None
    elif zones:
        device, gateway = ", ".join(zones), route.gateway
    else:
        device, gateway = route.device, route.gateway
    if (route.dynamic_gateway or "").lower() == "enable":
        gateway = "Dynamic gateway" if not gateway else gateway
    return {
        "destination": destination,
        "destination_origin": origin,
        "device": device,
        "gateway": gateway,
        "distance": distance,
        "distance_origin": "Explicit" if route.distance is not None else "FortiOS default",
        "priority": priority,
        "priority_origin": "Explicit" if route.priority is not None else "FortiOS default",
        "status": route.status or "enable",
        "status_origin": "Explicit" if route.status else "FortiOS default",
    }
