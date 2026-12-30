"""FortiGate Excel row builders for interfaces, zones, hardware switches, DHCP, and IPAM."""

from __future__ import annotations

from collections import defaultdict
from typing import TYPE_CHECKING, Any, Iterator, Sequence

from fwmigrate.vendors.fortigate.transform.address_families import (
    ipv4_dhcp_servers,
    ipv6_dhcp_servers,
)
from ...relationships.references.ipam import build_ipam_pool_index, resolve_ipam_pool
from ...security.extraction import sanitize_source_attributes
from ..excel_common import (
    _add_analysis_status,
    _additional_settings,
    _additional_source_settings,
    _enabled_text,
    _interface_source_values,
    _model_rows,
    _overlay_safe_raw,
)

if TYPE_CHECKING:
    from ..excel import _ExcelContext


def _interface_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    topology = {(item.vdom, item.name): item for item in context.derived.topology.interfaces}
    interfaces = {(item.vdom, item.name): item for item in context.config.network.interfaces}
    children: dict[tuple[str, str], list[tuple[str, str]]] = defaultdict(list)
    owned: set[tuple[str, str]] = set()
    for index, interface in enumerate(context.config.network.interfaces):
        key = (interface.vdom, interface.name)
        top = context.derived.topology.interfaces[index] if index < len(context.derived.topology.interfaces) else None
        parent_index = top.hierarchy_parent_index if top else None
        if isinstance(parent_index, int) and 0 <= parent_index < len(context.config.network.interfaces):
            parent = context.config.network.interfaces[parent_index]
            parent_key = (parent.vdom, parent.name)
            if parent_key in interfaces:
                children[parent_key].append(key)
                owned.add(key)

    vpns_by_interface: dict[tuple[str, str], list[Any]] = defaultdict(list)
    vpns = {(item.vdom, item.name): item for item in context.config.vpn.ipsec_phase1}
    for vpn in context.derived.topology.vpns:
        if vpn.attached_interface:
            vpns_by_interface[(vpn.vdom, vpn.attached_interface)].append(vpn)

    def rank(key: tuple[str, str]) -> tuple[int, str]:
        return _interface_rank(topology.get(key), interfaces[key])

    roots = sorted(
        (key for key in interfaces if key not in owned and not interfaces[key].interface),
        key=rank,
    )
    zones_by_interface: dict[tuple[str, str], list[str]] = defaultdict(list)
    for zone in context.config.network.zones:
        for member in zone.members:
            zones_by_interface[(zone.vdom, member)].append(zone.name)
    visited: set[tuple[str, str]] = set()
    emitted_vpns: set[tuple[str, str]] = set()

    def emit_vpn(vpn_top: Any, prefix: str = "", depth: int = 0) -> Iterator[dict[str, Any]]:
        vpn_key = (vpn_top.vdom, vpn_top.name)
        if vpn_key in emitted_vpns:
            return
        emitted_vpns.add(vpn_key)
        vpn = vpns.get(vpn_key)
        if vpn is None:
            return
        row = {
            "__outline_level__": depth,
            "__topology_kind__": "vpn",
            "Name": vpn.name,
            "Display Name": f"{prefix}{_topology_symbol('vpn')} {vpn.name}",
            "Type": vpn.type,
            "Parent Interface": vpn_top.attached_interface,
            "Aggregate": vpn_top.aggregate,
            "Physical Interfaces": list(vpn_top.physical_interfaces),
            "Topology Path": list(vpn_top.path),
            "VDOM": vpn.vdom,
            "Topology Issues": list(vpn_top.issues),
            "Source Explicit Fields": sorted(vpn.explicit_fields),
            "Additional Settings": sanitize_source_attributes(vpn.raw_extra),
        }
        _add_analysis_status(
            row,
            context,
            vdom=vpn.vdom,
            names=(vpn.name,),
            domains=("ipsec_phase1", "vpn_topology"),
            extra_reasons=vpn_top.issues,
        )
        _overlay_safe_raw(row, row["Additional Settings"], headers)
        yield row

    def emit_interface(
        key: tuple[str, str], prefix: str = "", child_indent: str = "", depth: int = 0
    ) -> Iterator[dict[str, Any]]:
        if key in visited:
            return
        visited.add(key)
        interface = interfaces[key]
        key = (interface.vdom, interface.name)
        top = topology.get(key)
        row = {
            "__outline_level__": depth,
            "__topology_kind__": top.kind if top else interface.type,
            "Name": interface.name,
            "Display Name": f"{prefix}{_topology_symbol(top.kind if top else None)} {interface.name}",
            "Alias": interface.alias,
            "Zone": zones_by_interface.get(key, []),
            "IP / Prefix": interface.ip,
            "Type": interface.type,
            "Role": interface.role,
            "Addressing Mode": interface.mode,
            "Management Access": interface.allowaccess,
            "VLAN ID": interface.vlanid,
            "Parent Interface": interface.interface,
            "Hierarchy Parent": top.hierarchy_parent if top else None,
            "Relationship Type": top.relationship_type if top else None,
            "Aggregate": top.aggregate if top else None,
            "Physical Interfaces": list(top.physical_interfaces) if top else [],
            "Topology Path": list(top.path) if top else [interface.name],
            "Members": list(top.members) if top else interface.members,
            "FortiLink": interface.fortilink,
            "FortiLink Split Interface": interface.fortilink_split_interface,
            "FortiLink Neighbor Detect": interface.fortilink_neighbor_detect,
            "FortiLink Backup Link": interface.fortilink_backup_link,
            "Auto Auth Extension Device": interface.auto_auth_extension_device,
            "LACP Mode": interface.lacp_mode,
            "LACP Speed": interface.lacp_speed,
            "Minimum Links": interface.min_links,
            "Status": _enabled_text(interface.status),
            "Description": interface.description,
            "NetFlow Sampler": interface.netflow_sampler, "Speed": interface.speed,
            "Remote IP": interface.remote_ip,
            "IKE SAML Server": interface.ike_saml_server,
            "Source Check": interface.src_check, "Secondary IP Enabled": interface.secondary_ip,
            "FortiIPAM Managed": interface.ip_managed_by_fortiipam,
            "VDOM": interface.vdom,
            "Topology Issues": list(top.issues) if top else [],
            "Source Explicit Fields": sorted(interface.explicit_fields),
            "Additional Settings": sanitize_source_attributes(interface.raw_extra),
        }

        _add_analysis_status(
            row,
            context,
            vdom=interface.vdom,
            names=(interface.name,),
            domains=("interface", "interface_topology"),
        )
        source_values = _interface_source_values(
            context,
            vdom=interface.vdom,
            name=interface.name,
        )

        row["Secondary IPv4 Addresses"] = [secondary.ip for secondary in interface.secondary_ips if secondary.ip]
        _overlay_safe_raw(row, source_values, headers)
        row["Additional Settings"] = _additional_source_settings(
            source_values,
            row,
            headers,
        )
        yield row

        child_keys = tuple(sorted((item for item in dict.fromkeys(children.get(key, ())) if item in interfaces), key=rank))
        vpn_children = tuple(vpns_by_interface.get(key, ()))
        children_count = len(child_keys) + len(vpn_children)
        child_number = 0
        for child_key in child_keys:
            child_number += 1
            last = child_number == children_count
            yield from emit_interface(
                child_key,
                child_indent + ("└─ " if last else "├─ "),
                child_indent + ("   " if last else "│  "),
                depth + 1,
            )
        for vpn_top in vpn_children:
            child_number += 1
            last = child_number == children_count
            yield from emit_vpn(vpn_top, child_indent + ("└─ " if last else "├─ "), depth + 1)

    for key in roots:
        yield from emit_interface(key)
    for key in sorted(interfaces, key=rank):
        yield from emit_interface(key)
    for vpn_top in context.derived.topology.vpns:
        if (vpn_top.vdom, vpn_top.name) not in emitted_vpns:
            yield from emit_vpn(vpn_top)


def _interface_rank(topology: Any, interface: Any) -> tuple[int, str]:
    return (
        {"aggregate": 0, "hardware_switch": 0, "software_switch": 0, "switch": 0, "physical": 1, "vlan": 2, "logical": 3, "tunnel": 4}.get(
            topology.kind if topology else None,
            5,
        ),
        interface.name,
    )


def _topology_symbol(kind: str | None) -> str:
    return {"aggregate": "◆", "hardware_switch": "▰", "software_switch": "▱", "switch": "▱", "physical": "●", "vlan": "▣", "logical": "◇", "tunnel": "◇", "vpn": "◈"}.get(kind, "◇")


def _interface_secondary_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    for interface in context.config.network.interfaces:
        for item in interface.secondary_ips:
            row = {
                "Interface": interface.name,
                "ID": item.id,
                "IP / Prefix": item.ip,
                "Management Access": item.allowaccess,
                "HA Priority": item.ha_priority,
                "VDOM": interface.vdom,
                "Additional Settings": _additional_settings(item, sheet_name="Interface Secondary IPs"),
            }
            _add_analysis_status(
                row,
                context,
                vdom=interface.vdom,
                names=(interface.name, item.id),
            )
            _overlay_safe_raw(row, row["Additional Settings"], headers)
            yield row


def _zone_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    for item in context.config.network.zones:
        row = {
            "Name": item.name,
            "Members": item.members,
            "Description": item.description,
            "Intrazone": item.intrazone,
            "VDOM": item.vdom,
            "Additional Settings": _additional_settings(item, sheet_name="Zones"),
        }
        _add_analysis_status(row, context, vdom=item.vdom, names=(item.name,), domains=('zone',))
        _overlay_safe_raw(row, row["Additional Settings"], headers)
        yield row


def _hardware_switch_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    for item in context.config.switching.virtual_switches:
        yield {
            "Type": "virtual", "Name": item.name, "VDOM": item.vdom,
            "Physical Switch": item.physical_switch, "VLAN": item.vlan,
            "Ports": [port.model_dump(mode="json") for port in item.ports],
            "SPAN": item.span, "SPAN Source Ports": item.span_source_port,
            "SPAN Destination Port": item.span_dest_port,
            "Additional Settings": _additional_settings(item),
        }
    for item in context.config.switching.physical_switches:
        yield {
            "Type": "physical", "Name": item.name, "VDOM": item.vdom,
            "Age Enabled": item.age_enable, "Age Value": item.age_val,
            "Additional Settings": _additional_settings(item),
        }


def _dhcp_server_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context,
        ipv4_dhcp_servers(context.config),
        headers,
        {
            "Server ID": "id",
            "Interface": "interface",
            "Status": "status",
            "Server Type": "server_type",
            "IP Mode": "ip_mode",
            "Default Gateway": "default_gateway",
            "Netmask": "netmask",
            "Lease Time": "lease_time",
            "NTP Service": "ntp_service",
            "NTP Server 1": "ntp_server1",
            "NTP Server 2": "ntp_server2",
            "NTP Server 3": "ntp_server3",
            "VCI Match": "vci_match",
            "VCI Strings": "vci_string",
            "DNS Service": "dns_service",
            "DNS Server 1": "dns_server1",
            "DNS Server 2": "dns_server2",
            "DNS Server 3": "dns_server3",
            "DNS Server 4": "dns_server4",
            "Timezone Option": "timezone_option",
            "Timezone": "timezone",
            "Relay Agent": "relay_agent",
            "VDOM": "vdom",
        },
        domains=('dhcp_server',),
    )


def _dhcp_ip_range_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    return _dhcp_child_rows(context, headers, "ip_ranges")


def _dhcp_exclude_range_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    return _dhcp_child_rows(context, headers, "exclude_ranges")


def _dhcp_reservation_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    for server in ipv4_dhcp_servers(context.config):
        for item in server.reserved_addresses:
            row = {
                "Server ID": server.id,
                "Interface": server.interface,
                "Reservation ID": item.id,
                "IP Address": item.ip,
                "MAC Address": item.mac,
                "Description": item.description,
                "Action": item.action,
                "Type": item.type,
                "VDOM": server.vdom,
                "Extraction Status": "EXTRACTED",
                "Source Explicit Fields": sorted(item.explicit_fields),
                "Additional Settings": _additional_settings(item, sheet_name="DHCP Reservations"),
            }
            _overlay_safe_raw(row, row["Additional Settings"], headers)
            _add_analysis_status(row, context, vdom=server.vdom, names=(server.id, item.id), domains=('dhcp_server',))
            yield row


def _dhcp_child_rows(
    context: _ExcelContext,
    headers: Sequence[str],
    attribute: str,
) -> Iterator[dict[str, Any]]:
    for server in ipv4_dhcp_servers(context.config):
        for item in getattr(server, attribute):
            row = {
                "Server ID": server.id,
                "Interface": server.interface,
                "Range ID": item.id,
                "Source ID": item.id,
                "Start IP": item.start_ip,
                "End IP": item.end_ip,
                "Lease Time": item.lease_time,
                "VDOM": server.vdom,
                "Extraction Status": "EXTRACTED",
                "Manual Review": "No",
                "Source Explicit Fields": sorted(item.explicit_fields),
                "Additional Settings": _additional_settings(
                    item,
                    sheet_name="DHCP IP Ranges" if attribute == "ip_ranges" else "DHCP Exclude Ranges",
                ),
            }
            _overlay_safe_raw(row, row["Additional Settings"], headers)
            _add_analysis_status(row, context, vdom=server.vdom, names=(server.id, item.id), domains=('dhcp_server',))
            yield row


def _dhcp6_server_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    for item in ipv6_dhcp_servers(context.config):
        yield {
            "ID": item.id, "VDOM": item.vdom, "Interface": item.interface, "Status": item.status,
            "Subnet": item.subnet, "IP Mode": item.ip_mode, "Prefix Mode": item.prefix_mode,
            "Rapid Commit": item.rapid_commit, "Lease Time": item.lease_time,
            "DNS Service": item.dns_service, "DNS Search List": item.dns_search_list,
            "DNS Servers": [value for value in (item.dns_server1, item.dns_server2, item.dns_server3, item.dns_server4) if value],
            "Domain": item.domain,
            "IP Ranges": [child.model_dump(mode="json") for child in item.ip_ranges],
            "Prefix Ranges": [child.model_dump(mode="json") for child in item.prefix_ranges],
            "Options": [child.model_dump(mode="json") for child in item.options],
            "Additional Settings": _additional_settings(item),
        }


def _ipam_pool_rows(context: _ExcelContext, headers: Sequence[str]):
    for ipam in context.config.network.ipam_settings:
        for pool in ipam.pools:
            yield {"Name": pool.name, "Subnet": pool.subnet, "Description": pool.description,
                   "Exclusions": [item.model_dump(mode="json") for item in pool.exclusions],
                   "VDOM": ipam.vdom, "Additional Settings": _additional_settings(pool)}


def _ipam_rule_rows(context: _ExcelContext, headers: Sequence[str]):
    for ipam in context.config.network.ipam_settings:
        relationship_context = context.derived.relationship_context
        pool_index = (
            relationship_context.ipam_pool_index(ipam)
            if relationship_context is not None
            else build_ipam_pool_index(ipam)
        )
        for rule in ipam.rules:
            yield {"Name": rule.name, "Device": rule.device, "Interface": rule.interface, "Role": rule.role,
                   "DHCP": rule.dhcp, "Pool": rule.pool,
                   "Pool Resolution": resolve_ipam_pool(ipam, rule.pool, index=pool_index),
                   "Description": rule.description, "VDOM": ipam.vdom, "Additional Settings": _additional_settings(rule)}
