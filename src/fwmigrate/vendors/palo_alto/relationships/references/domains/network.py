"""Network domain reference collection (interfaces, zones, SD-WAN, DHCP, VLAN, vwire, GRE, DNS)."""

from __future__ import annotations

from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
from ..index import ReferenceIndex
from ..models import PANReferenceResolution
from ..resolver import (
    append_network_address_reference,
    append_user_reference,
    resolve_interface_reference,
    resolve_reference,
    resolve_zone_protection_reference,
)


def collect_network_references(
    config: PANOSConfig,
    index: ReferenceIndex,
    result: list[PANReferenceResolution],
) -> None:
    present_families = index.present_families

    for owner in (*config.network.interfaces, *config.network.interface_units):
        if owner.netflow_profile:
            result.append(
                resolve_reference(index, owner, "netflow_profile", owner.netflow_profile, ("netflow-server-profile",), owner_family="interface")
            )
        for name in owner.ipv4_addresses or ():
            append_network_address_reference(result, index, owner, "ipv4_addresses", name, "interface")
        if owner.sdwan_interface_profile:
            result.append(
                resolve_reference(
                    index, owner, "sdwan_interface_profile", owner.sdwan_interface_profile, ("sdwan-interface-profile",), owner_family="interface"
                )
            )

    for zone in config.network.zones:
        for name in zone.members or ():
            result.append(resolve_interface_reference(index, zone, "members", name, owner_family="zone"))
        if zone.zone_protection_profile:
            result.append(resolve_zone_protection_reference(index, zone, zone.zone_protection_profile))
        if zone.log_setting:
            result.append(
                resolve_reference(
                    index, zone, "log_setting", zone.log_setting, ("log-setting",), owner_family="zone", source_only="log-setting" not in present_families
                )
            )

    for rule in config.network.sdwan_rules:
        for field, names, families, source_only in (
            ("from_zones", rule.from_zones, ("zone",), False),
            ("to_zones", rule.to_zones, ("zone",), False),
            ("source", rule.source, ("address", "address-group"), False),
            ("destination", rule.destination, ("address", "address-group"), False),
            ("service", rule.service, ("service", "service-group"), False),
            ("tags", rule.tags, ("tag",), False),
            ("application", rule.application, ("application",), True),
        ):
            for name in names or ():
                result.append(resolve_reference(index, rule, field, name, families, owner_family="sdwan-rule", source_only=source_only))
        for name in rule.source_user or ():
            append_user_reference(result, index, rule, "source_user", name, "sdwan-rule")
        for field, family in (
            ("path_quality_profile", "sdwan-path-quality-profile"),
            ("saas_quality_profile", "sdwan-saas-quality-profile"),
            ("error_correction_profile", "sdwan-error-correction-profile"),
            ("traffic_distribution_profile", "sdwan-traffic-distribution-profile"),
        ):
            name = getattr(rule, field)
            if name:
                result.append(resolve_reference(index, rule, field, name, (family,), owner_family="sdwan-rule"))

    for server in config.network.dhcp_servers:
        if server.interface:
            result.append(resolve_interface_reference(index, server, "interface", server.interface, owner_family="dhcp-server"))
        if server.inheritance_source:
            result.append(resolve_interface_reference(index, server, "inheritance_source", server.inheritance_source, owner_family="dhcp-server"))

    for vlan in config.network.vlans:
        if vlan.virtual_interface:
            result.append(resolve_interface_reference(index, vlan, "virtual_interface", vlan.virtual_interface, owner_family="vlan"))
        for iface in vlan.interfaces or ():
            result.append(resolve_interface_reference(index, vlan, "interfaces", iface, owner_family="vlan"))

    for vwire in config.network.virtual_wires:
        for field in ("interface1", "interface2"):
            iface = getattr(vwire, field, None)
            if iface:
                result.append(resolve_interface_reference(index, vwire, field, iface, owner_family="virtual-wire"))

    for gre in config.network.gre_tunnels:
        if gre.tunnel_interface:
            result.append(resolve_interface_reference(index, gre, "tunnel_interface", gre.tunnel_interface, owner_family="gre-tunnel"))
        local_interface = (gre.local_address or {}).get("interface")
        if isinstance(local_interface, str) and local_interface:
            result.append(resolve_interface_reference(index, gre, "local_address.interface", local_interface, owner_family="gre-tunnel"))

    for proxy in config.network.dns_proxies:
        for iface in proxy.interfaces or ():
            result.append(resolve_interface_reference(index, proxy, "interfaces", iface, owner_family="dns-proxy"))


__all__ = ["collect_network_references"]
