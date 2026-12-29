from __future__ import annotations

from typing import Any


def _webvpn_attribute_names(value: Any) -> tuple[str, ...]:
    if hasattr(value, "explicit_fields"):
        return tuple(sorted(value.explicit_fields))
    if isinstance(value, dict):
        sensitive = (
            "password",
            "secret",
            "key",
            "token",
            "credential",
            "psk",
            "private",
        )
        return tuple(
            sorted(
                key
                for key in value
                if not any(word in key.casefold() for word in sensitive)
            )
        )
    return ()


from .shared import _name


def build_interface_rows(config, derived):
    interfaces_by_key = {
        (item.source_context, item.name): item for item in config.interfaces
    }
    interfaces = []
    for item in derived.interface_topology.interfaces:
        original = interfaces_by_key.get((item.source_context, item.name))
        interfaces.append(
            {
                "name": item.name,
                "display_name": item.nameif or item.name,
                "kind": item.kind,
                "management_only": original.management_only if original else None,
                "mtu": original.mtu if original else None,
                "speed": original.speed if original else None,
                "duplex": original.duplex if original else None,
                "ip": ([original.ip] if original and original.ip else [])
                + [
                    address.address
                    for address in (original.ipv6_addresses if original else ())
                ],
                "zone": [_name(zone) for zone in item.zones],
                "parent": _name(item.parent),
                "aggregate": _name(item.aggregate),
                "physical_interfaces": [
                    _name(value) for value in item.physical_interfaces
                ],
                "status": original.extraction_status if original else "DERIVED",
                "review": list(item.issues),
                "scope": item.source_context,
            }
        )
    return interfaces


def build_route_rows(derived):
    route_rows = [
        {
            "route_id": getattr(item.source_route, "name", None) or index,
            "destination": item.normalized_destination or item.configured_destination,
            "configured_destination": item.configured_destination,
            "mask": item.configured_mask,
            "gateway": item.gateway,
            "device": item.interface,
            "distance": item.configured_administrative_distance,
            "effective_distance": item.effective_administrative_distance,
            "track_id": item.track_id,
            "address_family": item.address_family,
            "status": "EXTRACTED" if item.normalized_destination else "REVIEW",
            "review": list(item.issues),
            "scope": item.source_context,
        }
        for index, item in enumerate(derived.routes.routes, 1)
    ]
    return route_rows
