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
        for route in context.routes:
            instance = route.routing_instance or "default"
            if instance_filter and instance != instance_filter:
                continue
            if route.disabled is True:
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
            context_key = "root" if context.context_type == "root" else f"{context.context_type} {context.name}"
            inactive = route.disabled is True or any(
                item.get("context", "root") == context_key
                and tuple(item.get("path") or ())
                and route_path[:len(tuple(item["path"]))] == tuple(item["path"])
                for item in inactive_hierarchies
            )

            next_hops = [hop.value for hop in route.next_hops if hop.value]
            next_hop_state = "configured" if next_hops else "not represented"
            candidates.append(
                {
                    "routing_instance": instance,
                    "context": context_name,
                    "type": "Configured static route",
                    "route_name": route.destination,
                    "destination": str(network),
                    "prefix_len": network.prefixlen,
                    "next_hop": ", ".join(next_hops) if next_hops else route.next_table or "-",
                    "interface": "-",
                    "preference": route.preference,
                    "metric": route.metric,
                    "disabled": route.disabled,
                    "effective_state": "INACTIVE" if inactive else "CONFIGURED",
                    "next_hop_state": next_hop_state,
                    "source_path": route.source_attributes.get("source_path"),
                }
            )

    candidates.sort(
        key=lambda row: (
            -row["prefix_len"],
            row["effective_state"] == "INACTIVE",
            row["routing_instance"],
            row["context"] or "",
            row["route_name"],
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
            "Inactive and configured route state is shown; this result does not establish route resolution, selection, or installation."
        ),
    }
