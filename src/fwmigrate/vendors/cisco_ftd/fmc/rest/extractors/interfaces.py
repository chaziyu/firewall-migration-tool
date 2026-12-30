"""Security zone, interface group, and device interface extractors for Cisco FMC."""

from __future__ import annotations

from ....model import (
    CiscoFTDDeviceInterface,
    CiscoFTDInterfaceGroup,
    CiscoFTDInterfaceSource,
    CiscoFTDSecurityZone,
)
from .context_imports import FMCParsingContext, items_of, reference, refs_field


def _interface_address(item: dict) -> str | None:
    if item.get("address"):
        return str(item["address"])
    ipv4 = item.get("ipv4") if isinstance(item.get("ipv4"), dict) else {}
    static = ipv4.get("static") if isinstance(ipv4.get("static"), dict) else {}
    if static.get("address"):
        mask = static.get("netmask")
        return f"{static['address']}/{mask}" if mask else str(static["address"])
    return None


def _interface_zone_name(item: dict) -> str | None:
    sz = item.get("securityZone")
    if isinstance(sz, dict):
        return str(sz.get("name") or sz.get("id") or "") or None
    if isinstance(sz, str) and sz:
        return sz
    return None


def extract_interfaces(ctx: FMCParsingContext) -> dict[str, list]:
    objects = ctx.objects
    zones = [
        ctx.record(
            item,
            index,
            CiscoFTDSecurityZone,
            source_path="objects/securityzones",
            interfaces=refs_field(item, "interfaces"),
        )
        for index, item in enumerate(objects.get("securityzones", []), 1)
    ]
    interface_groups = [
        ctx.record(
            item,
            index,
            CiscoFTDInterfaceGroup,
            source_path="objects/interfacegroups",
            interfaces=refs_field(item, "interfaces", "members"),
        )
        for index, item in enumerate(objects.get("interfacegroups", []), 1)
    ]
    interfaces: list = [
        ctx.record(
            item,
            index,
            CiscoFTDDeviceInterface,
            source_path="objects/interfaces",
            interface_type=item.get("type"),
            address=item.get("address"),
            zone=reference(item["securityZone"]) if item.get("securityZone") else None,
        )
        for index, item in enumerate(objects.get("interfaces", []), 1)
    ]

    for device in items_of(ctx.payload.get("devices")):
        device_id = str(device.get("id") or "")
        device_name = str(device["name"]) if device.get("name") is not None else None
        resources = device.get("resources") if isinstance(device.get("resources"), dict) else {}
        interfaces.extend(
            ctx.record(
                item,
                index,
                CiscoFTDInterfaceSource,
                source_path="devices/resources/ftd_interfaces",
                parent_keys=(device_id,) if device_id else (),
                interface_type=item.get("interfaceType", item.get("type")),
                address=_interface_address(item),
                zone=_interface_zone_name(item),
                management_only=item.get("managementOnly") if isinstance(item.get("managementOnly"), bool) else None,
                shutdown=(not item["enabled"]) if isinstance(item.get("enabled"), bool) else None,
                device_id=device_id,
                source_attributes={
                    "device_id": device_id,
                    "device_name": device_name,
                    "domain_id": ctx.domain_id,
                    **({"ifname": item["ifname"]} if item.get("ifname") else {}),
                    **({"vlan_id": item["vlanId"]} if item.get("vlanId") is not None else {}),
                    **({"mtu": item["MTU"]} if item.get("MTU") is not None else {}),
                },
            )
            for index, item in enumerate(items_of(resources.get("ftd_interfaces")), 1)
        )
        interfaces.extend(
            ctx.record(
                item,
                index,
                CiscoFTDInterfaceSource,
                source_path="devices/resources/virtual_tunnel_interfaces",
                parent_keys=(device_id,) if device_id else (),
                interface_type=item.get("interfaceType", item.get("type")),
                address=_interface_address(item),
                zone=_interface_zone_name(item),
                management_only=item.get("managementOnly") if isinstance(item.get("managementOnly"), bool) else None,
                shutdown=(not item["enabled"]) if isinstance(item.get("enabled"), bool) else None,
                device_id=device_id,
                source_attributes={
                    "device_id": device_id,
                    "device_name": device_name,
                    "domain_id": ctx.domain_id,
                    "interface_family": "virtual_tunnel_interface",
                    **({"ifname": item["ifname"]} if item.get("ifname") else {}),
                },
            )
            for index, item in enumerate(items_of(resources.get("virtual_tunnel_interfaces")), 1)
        )

    return {
        "security_zones": zones,
        "interface_groups": interface_groups,
        "source_interfaces": interfaces,
    }
