"""Configuration-only Junos static route candidate lookup.

This module intentionally does not model the operational forwarding table.
An offline configuration cannot establish whether a configured route was
accepted, resolved, selected, or installed by Junos.
"""

from __future__ import annotations

from ipaddress import ip_address, ip_network
from typing import Any


def lookup_juniper_configured_routes(
    config: Any,
    dest_ip: str,
    *,
    routing_instance: str | None = None,
    inactive_hierarchies: tuple[dict[str, Any], ...] = (),
) -> dict[str, Any]:
    raw_ip = (dest_ip or "").strip()
    try:
        target = ip_address(raw_ip)
    except ValueError:
        return {
            "valid": False,
            "vendor": "juniper_srx",
            "error": f"Invalid IP address: '{raw_ip}'.",
        }

    instance_filter = (routing_instance or "").strip()
    candidates: list[dict[str, Any]] = []
    contexts = sorted(config.iter_contexts(), key=lambda item: (item.context_type, item.name))
    for context in contexts:
        context_name = None if context.context_type == "root" else f"{context.context_type} {context.name}"
        context_key = "root" if context.context_type == "root" else f"{context.context_type} {context.name}"

        def inactive_path(path):
            return any(
                item.get("context", "root") == context_key
                and tuple(item.get("path") or ())
                and path[:len(tuple(item["path"]))] == tuple(item["path"])
                for item in inactive_hierarchies
            )

        for interface in context.interfaces.values():
            for unit in interface.units.values():
                name = f"{interface.name}.{unit.unit}"
                memberships = [instance.name for instance in context.routing_instances.values() if name in instance.interfaces]
                instance = memberships[0] if len(memberships) == 1 else "default" if not memberships else None
                if instance_filter and instance != instance_filter:
                    continue
                for address in unit.addresses:
                    if address.family not in {"inet", "inet6"} or "/" not in address.address:
                        continue
                    try:
                        network = ip_network(address.address, strict=False)
                    except ValueError:
                        continue
                    if network.version != target.version or target not in network or not network.prefixlen:
                        continue
                    path = ("interfaces", interface.name, "unit", unit.unit, "family", address.family, "address", address.address)
                    inactive = interface.disabled is True or unit.disabled is True or inactive_path(path)
                    candidates.append({
                        "routing_instance": instance, "context": context_name,
                        "type": "Configured connected network", "destination": str(network),
                        "prefix_len": network.prefixlen, "next_hop": "Directly Connected",
                        "interface": name, "preference": 0, "metric": 0,
                        "effective_state": "INACTIVE" if inactive else "CONFIGURED" if instance is not None else "CONTEXT UNKNOWN",
                        "next_hop_state": "Configured interface address",
                    })
        for route in context.routes:
            instance = route.routing_instance or "default"
            if instance_filter and instance != instance_filter:
                continue
            try:
                network = ip_network(route.destination, strict=False)
            except ValueError:
                continue
            if network.version != target.version or target not in network:
                continue

            route_path = (
                ("routing-options", "static", "route", route.destination)
                if instance == "default"
                else ("routing-instances", instance, "routing-options", "static", "route", route.destination)
            )
            inactive = route.disabled is True or inactive_path(route_path)
            action = (route.action or "").lower()
            kind = {"discard": "Discard", "reject": "Reject"}.get(action, "Next table" if route.next_table else "Configured static route")
            for hop in route.next_hops or (None,):
                candidates.append({
                    "routing_instance": instance, "context": context_name,
                    "type": kind, "route_name": route.destination,
                    "destination": str(network), "prefix_len": network.prefixlen,
                    "next_hop": hop.value if hop else route.next_table or route.action or "-",
                    "interface": "-",
                    "preference": hop.preference if hop and hop.preference is not None else route.preference,
                    "metric": hop.metric if hop and hop.metric is not None else route.metric,
                    "disabled": route.disabled,
                    "effective_state": "INACTIVE" if inactive else "NO INSTALL" if route.installation == "no-install" else "CONFIGURED",
                    "next_hop_state": "Qualified next hop" if hop and hop.qualified else "Configured" if hop or route.next_table or route.action else "Not represented",
                    "source_path": route.source_attributes.get("source_path"),
                })

    candidates.sort(
        key=lambda row: (
            -row["prefix_len"],
            row["effective_state"] == "INACTIVE",
            row["routing_instance"] or "",
            row["context"] or "",
            row.get("route_name", row["interface"]),
        )
    )
    return {
        "valid": True,
        "vendor": "juniper_srx",
        "dest_ip": str(target),
        "routing_instance_filter": instance_filter or None,
        "selection_status": "CONFIGURED_CANDIDATES_ONLY",
        "winner": None,
        "candidates": candidates,
        "warning": (
            "Configured routes are not operational forwarding entries. "
            "Connected networks, static route actions and configured next hops are shown; this result does not establish route resolution, selection, or installation."
        ),
    }
