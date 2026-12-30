"""Object domain reference collection (addresses, services, groups, applications)."""

from __future__ import annotations

from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
from ..index import ReferenceIndex
from ..models import PANReferenceResolution
from ..resolver import resolve_reference


def collect_object_references(
    config: PANOSConfig,
    index: ReferenceIndex,
    result: list[PANReferenceResolution],
) -> None:
    for group in config.objects.address_groups:
        for name in group.static_members or ():
            result.append(
                resolve_reference(
                    index, group, "static_members", name, ("address", "address-group"), owner_family="address-group"
                )
            )
        for name in group.tags or ():
            result.append(resolve_reference(index, group, "tags", name, ("tag",), owner_family="address-group"))
    for group in config.objects.application_groups:
        for name in group.members or ():
            matched_group = bool(index.candidates("application-group", name, group.scope))
            matched_application = bool(index.candidates("application", name, group.scope))
            family = "application-group" if matched_group else "application"
            result.append(
                resolve_reference(
                    index,
                    group,
                    "members",
                    name,
                    (family,),
                    owner_family="application-group",
                    source_only=not (matched_group or matched_application),
                )
            )
    for address in config.objects.addresses:
        for name in address.tags or ():
            result.append(resolve_reference(index, address, "tags", name, ("tag",), owner_family="address"))
    for service in config.objects.services:
        for name in service.tags or ():
            result.append(resolve_reference(index, service, "tags", name, ("tag",), owner_family="service"))
    for group in config.objects.service_groups:
        for name in group.members or ():
            result.append(
                resolve_reference(index, group, "members", name, ("service", "service-group"), owner_family="service-group")
            )
        for name in group.tags or ():
            result.append(resolve_reference(index, group, "tags", name, ("tag",), owner_family="service-group"))


__all__ = ["collect_object_references"]
