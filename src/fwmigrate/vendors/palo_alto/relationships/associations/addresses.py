"""Explicit interface-to-address-object associations for source reporting."""

from __future__ import annotations

from collections import defaultdict
from ipaddress import ip_interface

from ...identity import source_identity
from ..scopes import scope_device_identity


def address_interface_associations(config) -> dict[tuple, tuple[str, ...]]:
    """Return mapping of address object source identities to referencing interface names."""
    by_name = defaultdict(list)
    for address in config.objects.addresses:
        if address.name and address.scope:
            by_name[address.name].append(address)

    source_by_name = defaultdict(list)
    for record in config.source_inventory:
        if record.kind == "address" and record.name and record.source_path.endswith("/address/entry") and record.scope:
            source_by_name[record.name].append(record)

    imports = defaultdict(set)
    for item in config.network.interface_imports:
        scope = item.scope
        device = scope_device_identity(scope)
        if scope and scope.kind == "vsys" and scope.vsys and device:
            for name in item.interfaces or ():
                imports[(device, name)].add(scope.vsys)

    result = defaultdict(list)
    owners = defaultdict(int)
    for item in (*config.network.interfaces, *config.network.interface_units):
        if item.scope and item.name:
            owners[(scope_device_identity(item.scope), item.name)] += 1
    for interface in (*config.network.interfaces, *config.network.interface_units):
        scope = interface.scope
        device = scope_device_identity(scope)
        if (
            not device
            or not interface.name
            or scope.kind != "device"
            or scope.template_stack
            or scope.template_provenance
            or owners[(device, interface.name)] != 1
        ):
            continue
        vsystems = imports.get((device, interface.name), set())
        if len(vsystems) > 1:
            continue
        values = [*(interface.ipv4_addresses or ()), *(item.address for item in interface.ipv6_addresses or ())]
        for name in values:
            if not name:
                continue
            try:
                ip_interface(name)
            except ValueError:
                pass
            else:
                continue
            if any(item.scope.kind not in {"shared", "vsys"} for item in source_by_name.get(name, ())):
                continue

            def in_scope(item):
                item_scope = item.scope
                return item_scope.kind == "shared" or (
                    item_scope.kind == "vsys"
                    and scope_device_identity(item_scope) == device
                    and (not vsystems or item_scope.vsys in vsystems)
                )

            candidates = [address for address in by_name.get(name, ()) if in_scope(address)]
            if len(candidates) != 1:
                continue
            records = [record for record in source_by_name.get(name, ()) if in_scope(record)]
            if len(records) != 1 or source_identity(records[0]).record_key != source_identity(candidates[0]).record_key:
                continue
            address = candidates[0]
            if address.scope.kind == "vsys" and (not vsystems or address.scope.vsys not in vsystems):
                continue
            key = source_identity(address).record_key
            if interface.name not in result[key]:
                result[key].append(interface.name)
    return {key: tuple(names) for key, names in result.items()}


__all__ = ["address_interface_associations"]
