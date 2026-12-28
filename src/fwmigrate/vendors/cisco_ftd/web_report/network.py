from __future__ import annotations


def build_route_rows(config, is_fmc_backup, result, scope_details, source_name, scope):
    route_sources = {
        (route.source_id, route.device_id, route.virtual_router): route
        for route in config.routes
        if route.source_id is not None
    }
    routes = []
    static_by_name = {r.name: r for r in config.static_routes} if is_fmc_backup else {}
    evidence = getattr(result.derived, "route_evidence", {})
    for item in result.derived.normalized_routes:
        static = static_by_name.get(item.source_name) if not item.source_id else None
        source_route = route_sources.get(
            (item.source_id, item.device_id, item.virtual_router)
        )
        details = (
            scope_details(source_route)
            if source_route is not None
            else {
                "source_context": None,
                "domain_id": None,
                "device_id": item.device_id,
                "device_name": None,
                "virtual_router_id": None,
                "virtual_router_name": item.virtual_router,
                "parent_policy_id": None,
                "parent_policy_name": None,
            }
        )
        routes.append(
            {
                "route_id": item.source_id or item.source_name,
                "source_id": item.source_id,
                "name": source_name(source_route)
                if source_route is not None
                else item.source_name,
                "destination": item.normalized_destination
                or item.configured_destination,
                "configured_destination": item.configured_destination,
                "gateway": item.gateway,
                "device": item.device_id or item.virtual_router,
                "distance": static.administrative_distance if static else None,
                **({"native_metric": source_route.metric, "tunneled": source_route.tunneled,
                    "native_route_bindings": source_route.source_attributes.get("native_route_bindings"),
                    "native_track_id": source_route.source_attributes.get("native_track_id")}
                   if source_route and source_route.source_plane == "fmc-backup-vms" else {}),
                **(
                    {
                        "interface": static.interface,
                        "track_id": static.source_attributes.get("track_id"),
                        "tunneled": static.source_attributes.get("tunneled"),
                    }
                    if static
                    else {}
                ),
                "status": "EXTRACTED" if item.normalized_destination else "REVIEW",
                **({"route_source_evidence": evidence.get("vms", {}).get(source_route.source_id)}
                   if source_route and source_route.source_plane == "fmc-backup-vms" else {}),
                **({"route_source_evidence": evidence.get("lina", {}).get(
                    static.source_attributes.get("source_line_number"))} if static and
                    static.source_attributes.get("source_plane") == "fmc-backup-lina" else {}),
                "review": [item.issue] if item.issue else [],
                "scope": scope(source_route)
                if source_route is not None
                else item.device_id or item.virtual_router,
                "scope_details": details,
                **details,
            }
        )
    return routes
