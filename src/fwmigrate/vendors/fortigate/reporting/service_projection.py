"""Project source service transports into the existing report rows."""

from dataclasses import replace

from ..transform.services.models import NormalizedServiceGroup


def _project_services(result, *, include_service_rows: bool):
    reserved = {}
    for item in (*result.definitions, *result.groups):
        reserved.setdefault(item.vdom, set()).add(item.name)
    services, groups = [], []
    for definition in result.definitions:
        if len(definition.transports) == 1:
            if include_service_rows:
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
            if include_service_rows:
                services.append(replace(transport, name=name, generated=True, comment=definition.comment))
        groups.append(NormalizedServiceGroup(definition.name, definition.vdom, tuple(members), definition.comment, True))
    return tuple(services), (*groups, *result.groups)


def project_service_rows(result):
    return _project_services(result, include_service_rows=True)


def project_service_groups(result):
    return _project_services(result, include_service_rows=False)[1]


def count_projected_services(result) -> int:
    return sum(1 if len(item.transports) == 1 else len(item.transports) for item in result.definitions)
