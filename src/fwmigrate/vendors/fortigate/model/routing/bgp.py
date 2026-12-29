from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGBGPNeighbor(FGScopedSourceModel):
    ip: str
    remote_as: int | None = None
    local_as: int | None = None
    interface: str | None = None
    update_source: str | None = None
    description: str | None = None
    shutdown: str | None = None
    bfd: str | None = None
    ebgp_enforce_multihop: str | None = None
    ebgp_multihop_ttl: int | None = None
    next_hop_self: str | None = None
    next_hop_self6: str | None = None
    route_reflector_client: str | None = None
    route_reflector_client6: str | None = None
    soft_reconfiguration: str | None = None
    soft_reconfiguration6: str | None = None
    capability_default_originate: str | None = None
    capability_default_originate6: str | None = None
    capability_graceful_restart: str | None = None
    capability_graceful_restart6: str | None = None
    default_originate_routemap: int | None = None
    route_map_in: str | None = None
    route_map_out: str | None = None
    route_map_in6: str | None = None
    route_map_out6: str | None = None
    prefix_list_in: str | None = None
    prefix_list_out: str | None = None
    prefix_list_in6: str | None = None
    prefix_list_out6: str | None = None
    filter_list_in: str | None = None
    filter_list_out: str | None = None
    distribute_list_in: str | None = None
    distribute_list_out: str | None = None
    neighbor_group: str | None = None
    keep_alive_timer: int | None = None
    holdtime_timer: int | None = None
    connect_timer: int | None = None
    weight: int | None = None
    advertisement_interval: int | None = None
    allowas_in: int | None = None
    allowas_in6: int | None = None
    maximum_prefix: int | None = None
    maximum_prefix6: int | None = None
    passive: str | None = None
    remove_private_as: str | None = None
    remove_private_as6: str | None = None
    as_override: str | None = None
    attribute_unchanged: str | None = None
    activate: str | None = None
    activate6: str | None = None
    additional_path: str | None = None
    additional_path6: str | None = None
    password_configured: bool = False


class FGBGPNetwork(FGScopedSourceModel):
    id: int | None = None
    prefix: str | None = None
    prefix6: str | None = None
    route_map: str | None = None
    backdoor: str | None = None
    network_import_check: str | None = None


class FGBGPRedistribute(FGScopedSourceModel):
    name: str
    status: str | None = None
    route_map: str | None = None


class FGBGPSettings(FGScopedSourceModel):
    vdom: str | None = "root"
    bgp_as: int | None = None
    router_id: str | None = None
    keepalive_timer: int | None = None
    holdtime_timer: int | None = None
    distance_external: int | None = None
    distance_internal: int | None = None
    distance_local: int | None = None
    ebgp_multipath: str | None = None
    ibgp_multipath: str | None = None
    additional_path: str | None = None
    additional_path6: str | None = None
    graceful_restart: str | None = None
    graceful_restart_time: int | None = None
    graceful_stalepath_time: int | None = None
    graceful_update_delay: int | None = None
    scan_time: int | None = None
    always_compare_med: str | None = None
    deterministic_med: str | None = None
    bestpath_as_path_ignore: str | None = None
    bestpath_cmp_routerid: str | None = None
    bestpath_med_confed: str | None = None
    bestpath_med_missing_as_worst: str | None = None
    client_to_client_reflection: str | None = None
    confederation_identifier: str | None = None
    enforce_first_as: str | None = None
    fast_external_failover: str | None = None
    log_neighbour_changes: str | None = None
    network_import_check: str | None = None
    synchronization: str | None = None
    tag_resolve_mode: str | None = None
    neighbors: list[FGBGPNeighbor] = Field(default_factory=list)
    neighbor_groups: list[FGBGPNeighbor] = Field(default_factory=list)
    networks: list[FGBGPNetwork] = Field(default_factory=list)
    networks6: list[FGBGPNetwork] = Field(default_factory=list)
    redistribute: list[FGBGPRedistribute] = Field(default_factory=list)
    redistribute6: list[FGBGPRedistribute] = Field(default_factory=list)
