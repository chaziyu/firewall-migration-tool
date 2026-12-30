"""Domain rules for network references."""

from __future__ import annotations

from .common import ReferenceOccurrenceBuilder
from fwmigrate.vendors.fortigate.transform.address_families import ipv4_dhcp_servers
from ..models import ReferenceKind


def enumerate_interfaces(builder: ReferenceOccurrenceBuilder) -> None:
    config = builder.config
    check = builder.check
    for interface in config.network.interfaces:
        builder.set_source(interface)
        if interface.interface:
            check(
                source_kind="interface",
                vdom=interface.vdom,
                source_name=interface.name,
                source_field="interface",
                names=(interface.interface,),
                kinds=(ReferenceKind.INTERFACE,),
            )

        check(
            source_kind="interface",
            vdom=interface.vdom,
            source_name=interface.name,
            source_field="members",
            names=interface.members,
            kinds=(ReferenceKind.INTERFACE,),
        )

    for zone in config.network.zones:
        builder.set_source(zone)
        check(
            source_kind="zone",
            vdom=zone.vdom,
            source_name=zone.name,
            source_field="members",
            names=zone.members,
            kinds=(ReferenceKind.INTERFACE,),
        )


def enumerate_dhcp_servers(builder: ReferenceOccurrenceBuilder) -> None:
    config = builder.config
    check = builder.check
    for server in ipv4_dhcp_servers(config):
        builder.set_source(server)
        if server.interface:
            check(
                source_kind="dhcp_server",
                vdom=server.vdom,
                source_name=str(server.id),
                source_field="interface",
                names=(server.interface,),
                kinds=(ReferenceKind.INTERFACE,),
            )
