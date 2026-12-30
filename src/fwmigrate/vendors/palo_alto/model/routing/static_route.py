from __future__ import annotations

from ..common.base import PANNamedSourceModel, PANNestedSourceModel


class PANRoutePathMonitorTarget(PANNestedSourceModel):
    name: str | None = None
    enabled: str | None = None
    source: str | None = None
    destination: str | None = None
    destination_fqdn: str | None = None
    interval: str | None = None
    count: str | None = None


class PANRoutePathMonitor(PANNestedSourceModel):
    enabled: str | None = None
    failure_condition: str | None = None
    hold_time: str | None = None
    targets: list[PANRoutePathMonitorTarget] | None = None


class PANStaticRoute(PANNamedSourceModel):
    router_type: str | None = None
    router_name: str | None = None
    vrf_name: str | None = None
    destination: str | None = None
    address_family: str | None = None
    nexthop_type: str | None = None
    nexthop_ip_address: str | None = None
    interface: str | None = None
    metric: str | None = None
    admin_distance: str | None = None
    route_table: str | None = None
    bfd_profile: str | None = None
    path_monitor: PANRoutePathMonitor | None = None
    nexthop: str | None = None
