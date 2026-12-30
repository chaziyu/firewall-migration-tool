"""Domain rules for nat references."""

from __future__ import annotations

from .common import ReferenceOccurrenceBuilder
from fwmigrate.vendors.fortigate.transform.address_families import (
    ipv4_vip_groups,
    ipv4_vips,
    ipv6_vip_groups,
)
from ..models import ReferenceKind


def enumerate_central_snat(builder: ReferenceOccurrenceBuilder) -> None:
    config = builder.config
    check = builder.check
    policy_interface_like = builder.policy_interface_like
    ipv4_address_like = builder.ipv4_address_like
    for rule in config.nat.central_snat_rules:
        builder.set_source(rule)
        for field, kinds in (
            ("orig_addr", ipv4_address_like),
            ("dst_addr", ipv4_address_like),
            ("orig_addr6", (ReferenceKind.ADDRESS6, ReferenceKind.ADDRESS_GROUP6)),
            ("dst_addr6", (ReferenceKind.ADDRESS6, ReferenceKind.ADDRESS_GROUP6)),
            ("srcintf", policy_interface_like),
            ("dstintf", policy_interface_like),
            ("nat_ippool", (ReferenceKind.IP_POOL,)),
            ("nat_ippool6", (ReferenceKind.IP_POOL6,)),
        ):
            check(
                source_kind="central_snat",
                vdom=rule.vdom,
                source_name=str(rule.policy_id),
                source_field=field,
                names=getattr(rule, field) or (),
                kinds=kinds,
            )


def enumerate_ipv6_vip_groups(builder: ReferenceOccurrenceBuilder) -> None:
    config = builder.config
    check = builder.check
    for group in ipv6_vip_groups(config):
        builder.set_source(group)
        check(
            source_kind="vip_group6",
            vdom=group.vdom,
            source_name=group.name,
            source_field="members",
            names=group.members,
            kinds=(ReferenceKind.VIP6,),
        )


def enumerate_vips(builder: ReferenceOccurrenceBuilder) -> None:
    config = builder.config
    index = builder.index
    check = builder.check
    service_like = builder.service_like
    for vip in ipv4_vips(config):
        builder.set_source(vip)
        if vip.extintf:
            check(
                source_kind="vip",
                vdom=vip.vdom,
                source_name=vip.name,
                source_field="extintf",
                names=(vip.extintf,),
                kinds=(ReferenceKind.INTERFACE,),
            )
        check(
            source_kind="vip",
            vdom=vip.vdom,
            source_name=vip.name,
            source_field="extaddr",
            names=vip.extaddr,
            kinds=(ReferenceKind.ADDRESS,),
        )
        if vip.mapped_addr:
            check(
                source_kind="vip",
                vdom=vip.vdom,
                source_name=vip.name,
                source_field="mapped_addr",
                names=(vip.mapped_addr,),
                kinds=(ReferenceKind.ADDRESS,),
            )
        check(
            source_kind="vip",
            vdom=vip.vdom,
            source_name=vip.name,
            source_field="service",
            names=vip.service,
            kinds=service_like,
        )
        for server in vip.realservers:
            builder.set_source(server, parent=vip)
            if server.address:
                check(
                    source_kind="vip",
                    vdom=vip.vdom,
                    source_name=vip.name,
                    source_field=f"realservers[{server.id}].address",
                    names=(server.address,),
                    kinds=(ReferenceKind.ADDRESS,),
                )
            if server.monitor and index.objects.get(ReferenceKind.LDB_MONITOR):
                check(
                    source_kind="vip",
                    vdom=vip.vdom,
                    source_name=vip.name,
                    source_field=f"realservers[{server.id}].monitor",
                    names=server.monitor,
                    kinds=(ReferenceKind.LDB_MONITOR,),
                )
        builder.set_source(vip)
        if vip.monitor and index.objects.get(ReferenceKind.LDB_MONITOR):
            check(
                source_kind="vip",
                vdom=vip.vdom,
                source_name=vip.name,
                source_field="monitor",
                names=vip.monitor,
                kinds=(ReferenceKind.LDB_MONITOR,),
            )


def enumerate_ipv4_vip_group_interfaces(builder: ReferenceOccurrenceBuilder) -> None:
    config = builder.config
    check = builder.check
    for group in ipv4_vip_groups(config):
        builder.set_source(group)
        if group.interface:
            check(
                source_kind="vip_group",
                vdom=group.vdom,
                source_name=group.name,
                source_field="interface",
                names=(group.interface,),
                kinds=(ReferenceKind.INTERFACE,),
            )
