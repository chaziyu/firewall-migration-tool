"""Allocate PAN-OS service children and groups from source transports."""

from dataclasses import replace

from fwmigrate.vendors.fortigate.transform.services.models import NormalizedServiceGroup


def split_service_definitions(result):
    reserved = {}
    for item in (*result.definitions, *result.groups):
        reserved.setdefault(item.vdom, set()).add(item.name)
    services, groups = [], []
    for definition in result.definitions:
        if len(definition.transports) == 1:
            services.append(replace(definition.transports[0], name=definition.name, comment=definition.comment))
            continue
        members = []
        for index, transport in enumerate(definition.transports, 1):
            base = f"{definition.name}-{index}"
            name, suffix = base, 2
            while name in reserved[definition.vdom]:
                name, suffix = f"{base}-{suffix}", suffix + 1
            reserved[definition.vdom].add(name)
            members.append(name)
            services.append(replace(transport, name=name, generated=True, comment=definition.comment))
        groups.append(NormalizedServiceGroup(definition.name, definition.vdom, tuple(members), definition.comment, True))
    return tuple(services), (*groups, *result.groups)
