"""FortiGate Excel row builders (network)."""

from __future__ import annotations

from collections import defaultdict
from typing import TYPE_CHECKING, Any, Iterator, Sequence


from ...security.extraction import sanitize_source_attributes
from ...relationships.references import (
    ReferenceKind,
    resolve_internet_service_name,
    resolve_ipam_pool,
    resolve_scoped_reference,
    resolve_sdwan_service_sla,
    resolve_switch_8021x_refs,
)
from ...relationships.managed_switch_topology import port_identity
from ..excel_common import (
    _add_analysis_status,
    _additional_settings,
    _additional_source_settings,
    _enabled_text,
    _interface_source_values,
    _model_rows,
    _nat_type,
    _overlay_safe_raw,
)

if TYPE_CHECKING:
    from ..excel import _ExcelContext


def _interface_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    topology = {(item.vdom, item.name): item for item in context.derived.topology.interfaces}
    interfaces = {(item.vdom, item.name): item for item in context.config.interfaces}
    children: dict[tuple[str, str], list[tuple[str, str]]] = defaultdict(list)
    owned: set[tuple[str, str]] = set()
    for index, interface in enumerate(context.config.interfaces):
        key = (interface.vdom, interface.name)
        top = context.derived.topology.interfaces[index] if index < len(context.derived.topology.interfaces) else None
        parent_index = top.hierarchy_parent_index if top else None
        if isinstance(parent_index, int) and 0 <= parent_index < len(context.config.interfaces):
            parent = context.config.interfaces[parent_index]
            parent_key = (parent.vdom, parent.name)
            if parent_key in interfaces:
                children[parent_key].append(key)
                owned.add(key)

    vpns_by_interface: dict[tuple[str, str], list[Any]] = defaultdict(list)
    vpns = {(item.vdom, item.name): item for item in context.config.ipsec_phase1}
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
    for zone in context.config.zones:
        for member in zone.members:
            zones_by_interface[(zone.vdom, member)].append(zone.name)
    visited: set[tuple[str, str]] = set()
    emitted_vpns: set[tuple[str, str]] = set()

    def emit_vpn(vpn_top: Any, prefix: str = "") -> Iterator[dict[str, Any]]:
        vpn_key = (vpn_top.vdom, vpn_top.name)
        if vpn_key in emitted_vpns:
            return
        emitted_vpns.add(vpn_key)
        vpn = vpns.get(vpn_key)
        if vpn is None:
            return
        row = {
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
        key: tuple[str, str], prefix: str = "", child_indent: str = ""
    ) -> Iterator[dict[str, Any]]:
        if key in visited:
            return
        visited.add(key)
        interface = interfaces[key]
        key = (interface.vdom, interface.name)
        top = topology.get(key)
        row = {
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
            )
        for vpn_top in vpn_children:
            child_number += 1
            last = child_number == children_count
            yield from emit_vpn(vpn_top, child_indent + ("└─ " if last else "├─ "))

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
    for interface in context.config.interfaces:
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
    for item in context.config.zones:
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

def _ip_pool_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context,
        [*context.config.ip_pools, *context.config.ip_pools6],
        headers,
        {
            "Name": "name",
            "Address Family": "address_family",
            "Type": "type",
            "Start IP": "startip",
            "End IP": "endip",
            "Source Start IP": "source_startip",
            "Source End IP": "source_endip",
            "Start Port": "startport",
            "End Port": "endport",
            "VDOM": "vdom",
            "Associated Interface": "associated_interface",
            "ARP Reply": "arp_reply",
            "ARP Interface": "arp_intf",
            "Permit Any Host": "permit_any_host",
            "Excluded IPs": "exclude_ip",
            "NAT64": "nat64",
            "Add NAT64 Route": "add_nat64_route",
            "NAT46": "nat46",
            "Add NAT46 Route": "add_nat46_route",
            "Description": "comments",
            "Comments": "comments",
            "Source Explicit Fields": "explicit_fields",
        },
        domains=('ip_pool', 'ip_pool6'),
    )

def _vip_rows(
    context: _ExcelContext,
    headers: Sequence[str],
) -> list[dict[str, Any]]:
    return _model_rows(
        context,
        [*context.config.vips, *context.config.vips6],
        headers,
        {
            "Name": "name",
            "Address Family": "address_family",
            "Type": "type",
            "Status": "status",
            "External IP": "extip",
            "External Address Objects": "extaddr",
            "External Interface": "extintf",
            "Mapped IPs": "mappedip",
            "Real Servers": lambda item: [
                ":".join(
                    str(value)
                    for value in (server.ip or server.address, server.port)
                    if value is not None
                )
                for server in getattr(item, "realservers", [])
            ],
            "Real Server Count": lambda item: len(getattr(item, "realservers", [])),
            "Port Mapping Type": "portmapping_type",
            "Port Forward": "portforward",
            "Protocol": "protocol",
            "External Port": "extport",
            "Mapped Port": "mappedport",
            "ARP Reply": "arp_reply",
            "NAT Source VIP": "nat_source_vip",
            "NAT64": "nat64",
            "NAT66": "nat66",
            "NDP Reply": "ndp_reply",
            "Services": "service",
            "Load Balance Method": "ldb_method",
            "Server Type": "server_type",
            "Monitors": "monitor",
            "Description": "comment",
            "VDOM": "vdom",
        },
        domains=('vip', 'vip6'),
    )

def _vip_real_server_rows(
    context: _ExcelContext,
    headers: Sequence[str],
) -> Iterator[dict[str, Any]]:

    for vip in context.config.vips:
        for item in vip.realservers:
            row = {
                "VIP Name": vip.name,
                "Server ID": item.id,
                "IP": item.ip,
                "Address": item.address,
                "Port": item.port,
                "Status": item.status,
                "Weight": item.weight,
                "Monitors": item.monitor,
                "VDOM": vip.vdom,
                "Additional Settings": _additional_settings(item, sheet_name="VIP Real Servers"),
            }
            _add_analysis_status(
                row,
                context,
                vdom=vip.vdom,
                names=(vip.name, item.id),
                domains=('vip',),
            )
            _overlay_safe_raw(row, row["Additional Settings"], headers)
            yield row

def _vip_group_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context,
        [*context.config.vip_groups, *context.config.vip_groups6],
        headers,
        {
            "Name": "name",
            "Address Family": "address_family",
            "Interface": "interface",
            "Members": "members",
            "Comments": "comments",
            "VDOM": "vdom",
        },
        domains=('vip_group', 'vip_group6'),
    )

def _nat_rows(
    context: _ExcelContext,
    headers: Sequence[str],
) -> Iterator[dict[str, Any]]:
    order_by_identity = _policy_orders(context)
    policies = {
        (policy.vdom, policy.policy_id): policy
        for policy in context.config.policies
        if policy.policy_id is not None and isinstance(order_by_identity.get((policy.vdom, policy.policy_id)), int)
    }

    for item in context.derived.nat:
        policy = policies.get(
            (item.vdom, item.policy_id)
        )

        row = {
            "Rule #": item.policy_id,
            "Policy Order": order_by_identity.get((item.vdom, item.policy_id)),
            "Policy Name": item.policy_name,
            "Source Interface": (
                policy.srcintf
                if policy is not None
                else []
            ),
            "Destination Interface": (
                policy.dstintf
                if policy is not None
                else list(item.egress_interfaces)
            ),
            "Source Addresses": (
                policy.srcaddr
                if policy is not None
                else []
            ),
            "Source IPv6 Addresses": (
                policy.srcaddr6
                if policy is not None
                else []
            ),
            "Destination Addresses": (
                policy.dstaddr
                if policy is not None
                else []
            ),
            "Destination IPv6 Addresses": (
                policy.dstaddr6
                if policy is not None
                else []
            ),
            "Services": (
                policy.service
                if policy is not None
                else []
            ),
            "NAT Enabled": _enabled_text(policy.nat) if policy is not None else None,
            "SNAT Type": _nat_type(item.translation_type),
            "SNAT Address": list(item.translated_addresses),
            "IP Pool Name": list(item.pool_names),
            "Egress Interfaces": list(
                item.egress_interfaces
            ),
            "VDOM": item.vdom,
        }

        _add_analysis_status(
            row,
            context,
            vdom=item.vdom,
            names=(
                item.policy_name,
                item.policy_id,
            ),
            extra_reasons=(
                (*item.issues, "Ambiguous policy identity; source policy fields were not joined.")
                if policy is None
                else item.issues
            ),
            domains=('nat',),
        )
        yield row

def _policy_orders(context: _ExcelContext) -> dict[tuple[str, int], int | str]:
    cached = getattr(context, "_policy_orders_cache", None)
    if cached is not None:
        return cached
    counts: dict[tuple[str, int], int] = defaultdict(int)
    orders: dict[tuple[str, int], int] = {}
    vdom_positions: dict[str, int] = defaultdict(int)
    for policy in context.config.policies:
        identity = (policy.vdom, policy.policy_id)
        counts[identity] += 1
        vdom_positions[policy.vdom] += 1
        orders[identity] = vdom_positions[policy.vdom]
    result = {
        identity: order if identity[1] is not None and counts[identity] == 1 else "Ambiguous identity"
        for identity, order in orders.items()
    }
    context._policy_orders_cache = result
    return result

def _route_rows(
    context: _ExcelContext,
    headers: Sequence[str],
) -> Iterator[dict[str, Any]]:
    return _model_rows(
        context,
        context.config.static_routes,
        headers,
        {
            "Route ID": "seq_num",
            "Destination": "dst",
            "Destination Address Object": "dstaddr",
            "Interface": "device",
            "Gateway": "gateway",
            "Distance": "distance",
            "Priority": "priority",
            "Status": "status",
            "SD-WAN Zone": "sdwan_zone",
            "Preferred Source": "preferred_source",
            "Source Prefix": "src",
            "Dynamic Gateway": "dynamic_gateway",
            "Blackhole": "blackhole",
            "Description": "comment",
            "Address Family": "address_family",
            "VDOM": "vdom",
        },
        domains=('static_route', 'static_route6'),
    )

def _dhcp_server_rows(
    context: _ExcelContext,
    headers: Sequence[str],
) -> list[dict[str, Any]]:
    return _model_rows(
        context,
        context.config.dhcp_servers,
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
    for server in context.config.dhcp_servers:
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
    for server in context.config.dhcp_servers:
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

def _sdwan_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    for item in context.config.sdwans:
        row = {
            "Status": item.status if "status" in item.explicit_fields and item.status is not None else "Not explicitly configured",
            "Load Balance Mode": item.load_balance_mode,
            "Extraction Status": "EXTRACTED",
            "Manual Review": "No",
            "Additional Settings": _additional_settings(item, sheet_name="SD-WAN"),
            "VDOM": item.vdom,
        }
        _overlay_safe_raw(row, row["Additional Settings"], headers)
        _add_analysis_status(row, context, vdom=item.vdom, names=(item.vdom,))
        yield row

def _sdwan_zone_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    for sdwan in context.config.sdwans:
        for item in sdwan.zones:
            row = {
                "Zone Name": item.name,
                "Additional Settings": _additional_settings(item, sheet_name="SD-WAN Zones"),
                "VDOM": sdwan.vdom,
            }
            _overlay_safe_raw(row, row["Additional Settings"], headers)
            _add_analysis_status(row, context, vdom=sdwan.vdom, names=(item.name,))
            yield row

def _sdwan_member_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    topology = {(item.vdom, item.name): item for item in context.derived.topology.interfaces}
    for sdwan in context.config.sdwans:
        for item in sdwan.members:
            top = topology.get((sdwan.vdom, item.interface or ""))
            row = {
                "ID": item.seq_num,
                "Interface": item.interface,
                "Zone": item.zone,
                "Gateway": item.gateway,
                "Source": item.source,
                "Cost": item.cost,
                "Weight": item.weight,
                "Priority": item.priority,
                "Status": item.status,
                "Additional Settings": _additional_settings(item, sheet_name="SD-WAN Members"),
                "VDOM": sdwan.vdom,
                "Physical Interfaces": list(top.physical_interfaces) if top else [],
                "Aggregate": top.aggregate if top else None,
                "Source Explicit Fields": sorted(item.explicit_fields),
            }
            _overlay_safe_raw(row, row["Additional Settings"], headers)
            _add_analysis_status(row, context, vdom=sdwan.vdom, names=(item.interface, item.seq_num), domains=('sdwan_member',))
            yield row

def _sdwan_health_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    for sdwan in context.config.sdwans:
        for item in sdwan.health_checks:
            first_sla = item.sla[0] if item.sla else None
            row = {
                "Name": item.name,
                "Server": item.server,
                "System DNS": item.system_dns,
                "Members": item.members,
                "Protocol": item.protocol,
                "Interval": item.interval,
                "Update Static Route": item.update_static_route,
                "Probe Packets": item.probe_packets,
                "Probe Timeout (ms)": item.probe_timeout,
                "Fail Time": item.failtime,
                "Recovery Time": item.recoverytime,
                "Latency (ms)": item.latency_threshold if item.latency_threshold is not None else (first_sla.latency_threshold if first_sla else None),
                "Jitter (ms)": item.jitter_threshold if item.jitter_threshold is not None else (first_sla.jitter_threshold if first_sla else None),
                "Packet Loss (%)": item.packetloss_threshold if item.packetloss_threshold is not None else (first_sla.packetloss_threshold if first_sla else None),
                "Additional Settings": _additional_settings(item, sheet_name="SD-WAN Health Checks"),
                "VDOM": sdwan.vdom,
            }
            _overlay_safe_raw(row, row["Additional Settings"], headers)
            _add_analysis_status(row, context, vdom=sdwan.vdom, names=(item.name,))
            yield row

def _sdwan_rule_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    for sdwan in context.config.sdwans:
        for item in sdwan.services:
            row = {
                "ID": item.id,
                "Name": item.name,
                "Status": item.status,
                "Mode": item.mode,
                "Link Cost Factor": item.link_cost_factor,
                "Source": item.src,
                "Destination": item.dst,
                "Protocol": item.protocol,
                "Start Port": item.start_port,
                "End Port": item.end_port,
                "Internet Service": item.internet_service,
                "Internet Service Names": item.internet_service_name,
                "Internet Service Resolution": {
                    name: resolve_internet_service_name(context.derived.references, vdom=sdwan.vdom, name=name)[0]
                    for name in item.internet_service_name or ()
                },
                "Application IDs": item.internet_service_app_ctrl,
                "Use Shortcut SLA": item.use_shortcut_sla,
                "Load Balance": item.load_balance,
                "Priority Members": item.priority_members,
                "Health Checks": item.health_check,
                "SLA Target Resolution": "; ".join(
                    f"{sla.health_check} #{sla.id}: {resolve_sdwan_service_sla(sdwan, sla)[0]}"
                    for sla in item.sla
                ),
                "Priority Zones": item.priority_zone,
                "Additional Settings": _additional_settings(item, sheet_name="SD-WAN Rules"),
                "VDOM": sdwan.vdom,
            }
            _overlay_safe_raw(row, row["Additional Settings"], headers)
            _add_analysis_status(row, context, vdom=sdwan.vdom, names=(item.id, item.name))
            yield row

def _sdwan_sla_target_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    for sdwan in context.config.sdwans:
        for health_check in sdwan.health_checks:
            for item in health_check.sla:
                row = {
                    "Health Check": health_check.name, "Target ID": item.id,
                    "Latency (ms)": item.latency_threshold, "Jitter (ms)": item.jitter_threshold,
                    "Packet Loss (%)": item.packetloss_threshold, "VDOM": sdwan.vdom,
                    "Additional Settings": _additional_settings(item, sheet_name="SD-WAN SLA Targets"),
                }
                _overlay_safe_raw(row, row["Additional Settings"], headers)
                _add_analysis_status(row, context, vdom=sdwan.vdom, names=(health_check.name, item.id))
                yield row

def _switch_8021x_rows(context: _ExcelContext, headers: Sequence[str]):
    for item in context.config.switch_8021x_policies:
        yield {"Name": item.name, "VDOM": item.vdom, "User Groups": item.user_group,
               "Guest VLAN": item.guest_vlan, "Auth Fail VLAN": item.auth_fail_vlan,
               "Timeout VLAN": item.authserver_timeout_vlan, "MAC Auth Bypass": item.mac_auth_bypass,
               "Open Auth": item.open_auth, "EAP Pass Through": item.eap_passthru,
               "Reference Resolution": resolve_switch_8021x_refs(context.derived.references, item),
               "Additional Settings": _additional_settings(item)}

def _switch_local_access_rows(context: _ExcelContext, headers: Sequence[str]):
    for item in context.config.switch_local_access_policies:
        yield {"Name": item.name, "VDOM": item.vdom, "Management Access": item.mgmt_allowaccess,
               "Internal Access": item.internal_allowaccess, "Additional Settings": _additional_settings(item)}

def _switch_lldp_rows(context: _ExcelContext, headers: Sequence[str]):
    for item in context.config.switch_lldp_profiles:
        yield {
            "Name": item.name, "VDOM": item.vdom, "MED TLVs": item.med_tlvs,
            "Auto ISL": item.auto_isl, "Auto ISL Hello Timer": item.auto_isl_hello_timer,
            "Auto ISL Receive Timeout": item.auto_isl_receive_timeout,
            "Auto ISL Port Group": item.auto_isl_port_group,
            "Additional Settings": _additional_settings(item),
        }

def _switch_qos_rows(context: _ExcelContext, headers: Sequence[str]):
    for item in context.config.switch_qos_policies:
        yield {
            "Name": item.name, "VDOM": item.vdom, "Default CoS": item.default_cos,
            "Queue Policy": item.queue_policy, "Additional Settings": _additional_settings(item),
        }

def _switch_vlan_rows(context: _ExcelContext, headers: Sequence[str]):
    for item in context.config.switch_vlan_policies:
        yield {
            "Name": item.name, "VDOM": item.vdom, "Description": item.description,
            "FortiLink": item.fortilink, "VLAN": item.vlan,
            "Allowed VLANs": item.allowed_vlans, "Untagged VLANs": item.untagged_vlans,
            "Allowed VLANs All": item.allowed_vlans_all, "Discard Mode": item.discard_mode,
            "Additional Settings": _additional_settings(item),
        }

def _ipam_pool_rows(context: _ExcelContext, headers: Sequence[str]):
    for ipam in context.config.system_ipam:
        for pool in ipam.pools:
            yield {"Name": pool.name, "Subnet": pool.subnet, "Description": pool.description,
                   "Exclusions": [item.model_dump(mode="json") for item in pool.exclusions],
                   "VDOM": ipam.vdom, "Additional Settings": _additional_settings(pool)}

def _ipam_rule_rows(context: _ExcelContext, headers: Sequence[str]):
    for ipam in context.config.system_ipam:
        for rule in ipam.rules:
            yield {"Name": rule.name, "Device": rule.device, "Interface": rule.interface, "Role": rule.role,
                   "DHCP": rule.dhcp, "Pool": rule.pool, "Pool Resolution": resolve_ipam_pool(ipam, rule.pool),
                   "Description": rule.description, "VDOM": ipam.vdom, "Additional Settings": _additional_settings(rule)}

def _dhcp6_server_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    for item in context.config.dhcp6_servers:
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

def _hardware_switch_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    for item in context.config.virtual_switches:
        yield {
            "Type": "virtual", "Name": item.name, "VDOM": item.vdom,
            "Physical Switch": item.physical_switch, "VLAN": item.vlan,
            "Ports": [port.model_dump(mode="json") for port in item.ports],
            "SPAN": item.span, "SPAN Source Ports": item.span_source_port,
            "SPAN Destination Port": item.span_dest_port,
            "Additional Settings": _additional_settings(item),
        }
    for item in context.config.physical_switches:
        yield {
            "Type": "physical", "Name": item.name, "VDOM": item.vdom,
            "Age Enabled": item.age_enable, "Age Value": item.age_val,
            "Additional Settings": _additional_settings(item),
        }

def _traffic_shaper_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context, context.config.traffic_shapers, headers,
        {"Name": "name", "Guaranteed Bandwidth": "guaranteed_bandwidth", "Maximum Bandwidth": "maximum_bandwidth", "Bandwidth Unit": "bandwidth_unit", "Priority": "priority", "Per-Policy": "per_policy", "DiffServ": "diffserv", "DSCP Marking Method": "dscp_marking_method", "VDOM": "vdom"},
        domains=("traffic_shaper",),
    )

def _ldb_monitor_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context, context.config.ldb_monitors, headers,
        {"Name": "name", "Type": "type", "Interval": "interval", "Timeout": "timeout", "Retry": "retry", "Port": "port", "Source IP": "src_ip", "HTTP Get": "http_get", "HTTP Match": "http_match", "VDOM": "vdom"},
        domains=("ldb_monitor",),
    )

def _bgp_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context, context.config.router_bgp, headers,
        {"BGP AS": "bgp_as", "Router ID": "router_id", "Keepalive Timer": "keepalive_timer", "Holdtime Timer": "holdtime_timer", "eBGP Multipath": "ebgp_multipath", "iBGP Multipath": "ibgp_multipath", "Graceful Restart": "graceful_restart", "Neighbor Count": lambda item: len(item.neighbors), "Network Count": lambda item: len(item.networks) + len(item.networks6), "VDOM": "vdom"},
        domains=("router_bgp",),
    )

def _ospf_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context, context.config.router_ospf, headers,
        {"Router ID": "router_id", "Default Information Originate": "default_information_originate", "ABR Type": "abr_type", "RFC1583 Compatible": "rfc1583_compatible", "Distance": "distance", "BFD": "bfd", "Area Count": lambda item: len(item.areas), "Interface Count": lambda item: len(item.ospf_interfaces), "Network Count": lambda item: len(item.networks), "VDOM": "vdom"},
        domains=("router_ospf",),
    )

def _prefix_list_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context, context.config.prefix_lists, headers,
        {"Name": "name", "Address Family": "address_family", "Rule Count": lambda item: len(item.rules), "Comments": "comments", "VDOM": "vdom"},
        domains=("prefix_list",),
    )

def _route_map_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context, context.config.route_maps, headers,
        {"Name": "name", "Rule Count": lambda item: len(item.rules), "Comments": "comments", "VDOM": "vdom"},
        domains=("route_map",),
    )

def _wifi_ssid_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context, context.config.wireless_vaps, headers,
        {"Name": "name", "SSID": "ssid", "Status": "status", "Local Bridging": "local_bridging", "Security": "security", "Encrypt": "encrypt", "Auth": "auth", "Passphrase Configured": "passphrase_configured", "RADIUS Server": "radius_server", "User Groups": "usergroup", "Schedule": "schedule", "VLAN ID": "vlanid", "VDOM": "vdom"},
        domains=("wireless_vap",),
    )

def _managed_fortiap_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context, context.config.wireless_wtps, headers,
        {"WTP ID": "wtp_id", "Name": "name", "WTP Profile": "wtp_profile", "Admin": "admin", "Location": "location", "WAN Port Mode": "wan_port_mode", "Override Allowaccess": "override_allowaccess", "Comments": "comment", "VDOM": "vdom"},
        domains=("wireless_wtp",),
    )

def _fortiap_profile_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context, context.config.wtp_profiles, headers,
        {"Name": "name", "Platform": "platform", "AP Country": "ap_country", "DTLS Policy": "dtls_policy", "LED State": "led_state", "Comments": "comment", "VDOM": "vdom"},
        domains=("wtp_profile",),
    )

def _wids_profile_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context, context.config.wids_profiles, headers,
        {"Name": "name", "Rogue AP Detection": "ap_scan", "Sensor Mode": "sensor_mode", "Passive Scan": "ap_scan_passive", "Comments": "comment", "VDOM": "vdom"},
        domains=("wids_profile",),
    )

def _managed_switch_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context, context.config.managed_switches, headers,
        {"Switch ID": "switch_id", "Name": "name", "Switch Group": "switch_group", "Status": "status", "Platform": "platform", "Serial": "sn", "Firmware Version": "firmware_provision_version", "Version": "version", "Directly Connected": "directly_connected", "Switch Profile": "switch_profile", "Port Count": lambda item: len(item.ports), "Description": "description", "VDOM": "vdom"},
        domains=("managed_switch",),
    )

def _managed_switch_port_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    topology_by_identity = {item.identity: item for item in context.derived.managed_switch_topology.ports}
    for switch in context.config.managed_switches:
        for port in switch.ports:
            topology = topology_by_identity.get(port_identity(switch, port))
            vlan_relationships = topology.vlan_relationships if topology else ()
            row = {
                "Switch ID": switch.switch_id, "Switch Name": switch.name,
                "Port": port.port_name, "Port Owner": port.port_owner,
                "Port Number": port.port_number,
                "Topology Identity": topology.identity if topology else port_identity(switch, port),
                "Port Type": port.type,
                "Trunk Members": list(topology.trunk_members) if topology else [],
                "Trunk Member Of": list(topology.trunk_member_of) if topology else [],
                "VLAN Relationships": [
                    f"{edge.relationship_type}: {edge.configured_name} -> {edge.target_id or edge.resolution}"
                    + (f" (FortiLink {edge.fortilink_interface}, VLAN ID {edge.target_vlan_id})"
                       if edge.resolution == "Resolved" else "")
                    for edge in vlan_relationships
                ],
                "MCLAG Enabled": port.mclag,
                "MCLAG Peer Identities": list(topology.mclag_peer_ids) if topology else [],
                "ISL Local Trunk": port.isl_local_trunk_name,
                "ISL Peer Device": port.isl_peer_device_name,
                "ISL Peer Serial": port.isl_peer_device_sn,
                "ISL Peer Port": port.isl_peer_port_name,
                "FortiGate Peer Device": port.fgt_peer_device_name,
                "FortiGate Peer Port": port.fgt_peer_port_name,
                "Relationship Issues": list(topology.issues) if topology else [],
                "FortiLink Port": port.fortilink_port,
                "Trunk": port.trunk, "Access Mode": port.access_mode,
                "VLAN": port.vlan, "Allowed VLANs": port.allowed_vlans,
                "Untagged VLANs": port.untagged_vlans,
                "MCLAG ICL Port Evidence": port.mclag_icl_port,
                "P2P Port Evidence": port.p2p_port,
                "Stacking Port Evidence": port.stacking_port,
                "Status": port.status, "Speed": port.speed,
                "PoE Status": port.poe_status, "LLDP Profile": port.lldp_profile,
                "VDOM": switch.owner_vdom or switch.vdom,
                "Source Explicit Fields": sorted(port.explicit_fields),
                "Additional Settings": sanitize_source_attributes(port.raw_extra),
            }
            _add_analysis_status(
                row, context, vdom=row["VDOM"], names=(switch.switch_id, port.port_name),
                domains=("managed_switch",),
                extra_reasons=topology.issues if topology else (),
            )
            yield row

def _managed_switch_relationship_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    for edge in context.derived.managed_switch_topology.edges:
        row = {
            "Source Identity": edge.source_id,
            "Relationship": edge.relationship_type,
            "Configured Reference": edge.configured_name,
            "Target Identity": edge.target_id,
            "Resolution": edge.resolution,
            "Evidence": edge.evidence,
            "FortiLink Interface": edge.fortilink_interface,
            "Target VLAN ID": edge.target_vlan_id,
            "Operational Status": edge.operational_status,
            "VDOM": edge.vdom,
        }
        yield row

def _fortilink_settings_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    for item in context.config.fortilink_settings:
        row = {
            "Name": item.name, "FortiLink Interface": item.fortilink,
            "Interface Resolution": (
                "Scope not established" if item.vdom is None else
                resolve_scoped_reference(context.derived.references, kind=ReferenceKind.INTERFACE, vdom=item.vdom, name=item.fortilink)[0]
            ),
            "Relationship Evidence": "explicit switch-controller fortilink-settings binding",
            "Inactive Timer": item.inactive_timer, "Link Down Flush": item.link_down_flush,
            "Onboarding VLAN": item.nac_ports.onboarding_vlan if item.nac_ports else None,
            "LAN Segment": item.nac_ports.lan_segment if item.nac_ports else None,
            "NAC LAN Interface": item.nac_ports.nac_lan_interface if item.nac_ports else None,
            "NAC Segment VLANs": item.nac_ports.nac_segment_vlans if item.nac_ports else [],
            "NAC Parent Key": item.nac_ports.parent_key if item.nac_ports else None,
            "NAC Member Change": item.nac_ports.member_change if item.nac_ports else None,
            "VDOM": item.vdom, "Source Explicit Fields": sorted(item.explicit_fields),
            "Additional Settings": sanitize_source_attributes(item.raw_extra),
        }
        _add_analysis_status(row, context, vdom=item.vdom, names=(item.name, item.fortilink or ""), domains=("fortilink_settings",))
        yield row

def _switch_port_policy_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context, context.config.switch_port_policies, headers,
        {"Name": "name", "User Groups": "user_group", "Guest VLAN": "guest_vlan", "Guest Auth Delay": "guest_auth_delay", "MAC Auth Bypass": "mac_auth_bypass", "EAP Pass Through": "eap_passthru", "Override RADIUS": "radius_timeout_overwrite", "FortiLink": "fortilink", "QoS Policy": "qos_policy", "VLAN Policy": "vlan_policy", "Bounce Port Link": "bounce_port_link", "Description": "description", "VDOM": "vdom"},
        domains=("switch_port_policy",),
    )

def _nac_policy_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context, context.config.nac_policies, headers,
        {"Name": "name", "Category": "category", "HW Vendor": "hw_vendor", "MAC": "mac", "OS": "os", "Assign VLAN": "assign_vlan", "Matched Devices": "matched_devices", "Switch Group": "switch_group", "User Group": "user_group", "Status": "status", "Description": "description", "VDOM": "vdom"},
        domains=("nac_policy",),
    )
