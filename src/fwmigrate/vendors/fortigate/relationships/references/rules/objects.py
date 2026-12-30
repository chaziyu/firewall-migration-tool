"""Domain rules for objects references."""

from __future__ import annotations

from .common import ReferenceOccurrenceBuilder
from fwmigrate.vendors.fortigate.transform.address_families import ipv4_vip_groups
from ..models import ReferenceKind


def enumerate_object_groups(builder: ReferenceOccurrenceBuilder) -> None:
    config = builder.config
    check = builder.check
    ipv4_address_like = builder.ipv4_address_like
    service_like = builder.service_like
    for address in config.objects.addresses:
        builder.set_source(address)
        if address.type == "interface-subnet" and address.interface:
            check(
                source_kind="address",
                vdom=address.vdom,
                source_name=address.name,
                source_field="interface",
                names=(address.interface,),
                kinds=(ReferenceKind.INTERFACE,),
            )

    for group in config.objects.address_groups:
        builder.set_source(group)
        check(
            source_kind="address_group",
            vdom=group.vdom,
            source_name=group.name,
            source_field="members",
            names=group.members or (),
            kinds=(
                ReferenceKind.ADDRESS6,
                ReferenceKind.ADDRESS_GROUP6,
            )
            if group.address_family == "ipv6"
            else ipv4_address_like,
        )

        check(
            source_kind="address_group",
            vdom=group.vdom,
            source_name=group.name,
            source_field="exclude_members",
            names=group.exclude_members or (),
            kinds=(
                ReferenceKind.ADDRESS6,
                ReferenceKind.ADDRESS_GROUP6,
            )
            if group.address_family == "ipv6"
            else ipv4_address_like,
        )

    for group in config.objects.service_groups:
        builder.set_source(group)
        check(
            source_kind="service_group",
            vdom=group.vdom,
            source_name=group.name,
            source_field="members",
            names=group.members or (),
            kinds=service_like,
        )

    for group in config.objects.schedule_groups:
        builder.set_source(group)
        check(
            source_kind="schedule_group",
            vdom=group.vdom,
            source_name=group.name,
            source_field="members",
            names=group.members or (),
            kinds=(ReferenceKind.SCHEDULE,),
        )

    for group in ipv4_vip_groups(config):
        builder.set_source(group)
        check(
            source_kind="vip_group",
            vdom=group.vdom,
            source_name=group.name,
            source_field="members",
            names=group.members or (),
            kinds=(ReferenceKind.VIP,),
        )
