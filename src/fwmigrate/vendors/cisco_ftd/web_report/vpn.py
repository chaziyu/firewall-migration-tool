from __future__ import annotations

from typing import Any


def build_vpn_rows(
    config, scope_details, source_name, name_by_id, is_fmc_backup, scope, value
):
    vpn_tunnels = []
    from ..vpn_reporting import archived_vpn_settings, vpn_setting_details

    settings = {}
    if is_fmc_backup:
        for collection, item in archived_vpn_settings(config):
            parent = item.source_attributes.get("parent_topology_id")
            if parent:
                settings.setdefault((item.source_plane, item.source_context, parent), []).append({
                    "collection": collection, "source_id": item.source_id, "name": item.name,
                    "settings": vpn_setting_details(item), "native_settings": item.raw_extra,
                })
    def topology_key(item, ident):
        return (item.source_plane, item.source_context, ident) if is_fmc_backup else ident

    endpoints_by_topo: dict[Any, list[Any]] = {}
    for item in config.s2s_vpn_endpoints:
        topo_id = item.source_attributes.get("parent_topology_id")
        if topo_id:
            endpoints_by_topo.setdefault(topology_key(item, topo_id), []).append(item)
    topology_keys = {topology_key(item, item.source_id) for item in config.s2s_vpn_topologies}
    for item in config.s2s_vpn_topologies:
        details = scope_details(item)
        topo_endpoints = endpoints_by_topo.get(topology_key(item, item.source_id or ""), [])
        peer_names = [source_name(ep) for ep in topo_endpoints if source_name(ep)]
        protected_nets = [
            pol.get("network-id")
            for ep in topo_endpoints
            for pol in (ep.raw_extra or {}).get("policies", ())
            if isinstance(pol, dict)
            and pol.get("type") == "ProtectedNetwork"
            and pol.get("network-id")
        ]
        if is_fmc_backup:
            protected_nets = [
                next((entry.get("name") for entry in pol.get("bindings", {}).get("network-id", ())
                      if entry.get("status") == "Resolved" and entry.get("name")), pol["network-id"])
                for ep in topo_endpoints for pol in (ep.raw_extra or {}).get("policies", ())
                if isinstance(pol, dict) and pol.get("type") == "ProtectedNetwork" and pol.get("network-id")
            ]
        vpn_tunnels.append(
            {
                "kind": "Site-to-site",
                "name": source_name(item),
                "peer": ", ".join(peer_names) if peer_names else None,
                "endpoints": peer_names,
                "protected_networks": protected_nets if is_fmc_backup else [
                    name_by_id.get(nid, nid) for nid in protected_nets],
                **(
                    {
                        "vpn_settings": settings.get((item.source_plane, item.source_context, item.source_id), []),
                        "endpoint_details": [
                            {
                                "name": ep.name,
                                "source_id": ep.source_id,
                                "device_relation": ep.source_attributes.get(
                                    "device_relation"
                                ),
                                "policies": ep.raw_extra.get("policies", []),
                            }
                            for ep in topo_endpoints
                        ]
                    }
                    if is_fmc_backup
                    else {}
                ),
                "source_plane": item.source_plane,
                "scope": scope(item),
                "scope_details": details,
                **details,
            }
        )
    for item in config.s2s_vpn_endpoints:
        if (
            item.source_attributes.get("parent_topology_id")
            and is_fmc_backup
            and topology_key(item, item.source_attributes["parent_topology_id"]) in topology_keys
        ):
            continue
        details = scope_details(item)
        vpn_tunnels.append(
            {
                "kind": "Site-to-site endpoint",
                "name": source_name(item),
                "peer": value(item),
                "source_plane": item.source_plane,
                "scope": scope(item),
                "scope_details": details,
                **details,
            }
        )
    return vpn_tunnels
