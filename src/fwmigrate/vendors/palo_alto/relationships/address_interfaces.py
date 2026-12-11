"""Explicit interface-to-address-object associations for source reporting."""

from collections import defaultdict
from ipaddress import ip_interface

from ..identity import source_identity


def address_interface_associations(config):
    by_name = defaultdict(list)
    for address in config.addresses:
        if address.name and address.scope:
            by_name[address.name].append(address)

    source_by_name = defaultdict(list)
    for record in config.source_inventory:
        if record.kind == "address" and record.name and record.source_path.endswith("/address/entry") and record.scope:
            source_by_name[record.name].append(record)

    imports = defaultdict(set)
    for item in config.interface_imports:
        scope = item.scope
        if scope and scope.kind == "vsys" and scope.vsys and (scope.device_serial or scope.device_name):
            device = scope.device_serial or scope.device_name
            for name in item.interfaces or ():
                imports[(device, name)].add(scope.vsys)

    result = defaultdict(list)
    owners = defaultdict(int)
    for item in (*config.interfaces, *config.interface_units):
        if item.scope and item.name:
            owners[((item.scope.device_serial or item.scope.device_name), item.name)] += 1
    for interface in (*config.interfaces, *config.interface_units):
        scope = interface.scope
        device = (scope.device_serial or scope.device_name) if scope else None
        if not device or not interface.name or scope.kind != "device" or scope.template_stack or scope.template_provenance or owners[(device, interface.name)] != 1:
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
                return item_scope.kind == "shared" or (item_scope.kind == "vsys"
                    and (item_scope.device_serial or item_scope.device_name) == device
                    and (not vsystems or item_scope.vsys in vsystems))

            candidates = [address for address in by_name.get(name, ()) if in_scope(address)]
            if len(candidates) != 1:
                continue
            records = [record for record in source_by_name.get(name, ()) if in_scope(record)]
            if len(records) != 1 or source_identity(records[0])[:4] != source_identity(candidates[0])[:4]:
                continue
            address = candidates[0]
            if address.scope.kind == "vsys" and (not vsystems or address.scope.vsys not in vsystems):
                continue
            key = source_identity(address)[:4]
            if interface.name not in result[key]:
                result[key].append(interface.name)
    return {key: tuple(names) for key, names in result.items()}
