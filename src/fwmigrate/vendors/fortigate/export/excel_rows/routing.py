"""FortiGate Excel row builders for NAT, VIPs/IP pools, routing, SD-WAN, and QoS."""

from __future__ import annotations

from collections import Counter
from fwmigrate.vendors.fortigate.transform.address_families import (
    ipv4_ip_pools,
    ipv4_vip_groups,
    ipv4_vips,
    ipv6_ip_pools,
    ipv6_vip_groups,
    ipv6_vips,
)
from ...reporting.firewall import policy_positions
from ...model.routing.static_route import static_route_report_values
from typing import TYPE_CHECKING, Any, Iterator, Sequence

from ...relationships.references.internet_service import resolve_internet_service_name
from ...relationships.topology.sdwan import resolve_sdwan_service_sla
from ...reporting.network import sdwan_health_values, sdwan_member_values, sdwan_rule_values
from ...reporting.topology import sdwan_topology_rows
from ..excel_common import (
    _add_analysis_status,
    _additional_settings,
    _enabled_text,
    _model_rows,
    _nat_type,
    _overlay_safe_raw,
)

if TYPE_CHECKING:
    from ..excel import _ExcelContext


def _ip_pool_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context,
        [*ipv4_ip_pools(context.config), *ipv6_ip_pools(context.config)],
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


def _vip_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context,
        [*ipv4_vips(context.config), *ipv6_vips(context.config)],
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


def _vip_real_server_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    for vip in ipv4_vips(context.config):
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
        [*ipv4_vip_groups(context.config), *ipv6_vip_groups(context.config)],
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


def _nat_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    order_by_identity = _policy_orders(context)
    policies = {
        (policy.vdom, policy.policy_id): policy
        for policy in context.config.firewall.firewall_policies
        if policy.policy_id is not None and isinstance(order_by_identity.get((policy.vdom, policy.policy_id)), int)
    }

    for item in context.derived.nat:
        policy = policies.get((item.vdom, item.policy_id))
        row = {
            "Rule #": item.policy_id,
            "Policy Order": order_by_identity.get((item.vdom, item.policy_id)),
            "Policy Name": item.policy_name,
            "Source Interface": policy.srcintf if policy is not None else [],
            "Destination Interface": policy.dstintf if policy is not None else list(item.egress_interfaces),
            "Source Addresses": policy.srcaddr if policy is not None else [],
            "Source IPv6 Addresses": policy.srcaddr6 if policy is not None else [],
            "Destination Addresses": policy.dstaddr if policy is not None else [],
            "Destination IPv6 Addresses": policy.dstaddr6 if policy is not None else [],
            "Services": policy.service if policy is not None else [],
            "NAT Enabled": _enabled_text(policy.nat) if policy is not None else None,
            "SNAT Type": _nat_type(item.translation_type),
            "SNAT Address": item.source_address_display,
            "NAT Applicability": item.applicability,
            "IP Pool Name": list(item.pool_names),
            "Egress Interfaces": list(item.egress_interfaces),
            "VDOM": item.vdom,
        }
        _add_analysis_status(
            row,
            context,
            vdom=item.vdom,
            names=(item.policy_name, item.policy_id),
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
    counts = Counter((policy.vdom, policy.policy_id) for policy in context.config.firewall.firewall_policies)
    result = {
        (policy.vdom, policy.policy_id): position
        if policy.policy_id is not None and counts[(policy.vdom, policy.policy_id)] == 1 else "Ambiguous identity"
        for policy, position in policy_positions(context.config.firewall.firewall_policies)
    }
    context._policy_orders_cache = result
    return result


def _route_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    rows = _model_rows(
        context,
        context.config.routing.static_routes,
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
    effective_headers = {"Destination": "destination", "Interface": "device", "Gateway": "gateway",
                         "Distance": "distance", "Priority": "priority", "Status": "status"}
    for item, row in zip(context.config.routing.static_routes, rows, strict=True):
        values = static_route_report_values(item, context.config)
        for header, key in effective_headers.items():
            if header in headers:
                row[header] = values[key]
        yield row


def _bgp_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context, context.config.routing.bgp_settings, headers,
        {"BGP AS": "bgp_as", "Router ID": "router_id", "Keepalive Timer": "keepalive_timer", "Holdtime Timer": "holdtime_timer", "eBGP Multipath": "ebgp_multipath", "iBGP Multipath": "ibgp_multipath", "Graceful Restart": "graceful_restart", "Neighbor Count": lambda item: len(item.neighbors), "Network Count": lambda item: len(item.networks) + len(item.networks6), "VDOM": "vdom"},
        domains=("router_bgp",),
    )


def _ospf_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context, context.config.routing.ospf_settings, headers,
        {"Router ID": "router_id", "Default Information Originate": "default_information_originate", "ABR Type": "abr_type", "RFC1583 Compatible": "rfc1583_compatible", "Distance": "distance", "BFD": "bfd", "Area Count": lambda item: len(item.areas), "Interface Count": lambda item: len(item.ospf_interfaces), "Network Count": lambda item: len(item.networks), "VDOM": "vdom"},
        domains=("router_ospf",),
    )


def _prefix_list_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context, context.config.routing.prefix_lists, headers,
        {"Name": "name", "Address Family": "address_family", "Rule Count": lambda item: len(item.rules), "Comments": "comments", "VDOM": "vdom"},
        domains=("prefix_list",),
    )


def _route_map_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context, context.config.routing.route_maps, headers,
        {"Name": "name", "Rule Count": lambda item: len(item.rules), "Comments": "comments", "VDOM": "vdom"},
        domains=("route_map",),
    )


def _sdwan_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    for item in context.config.network.sdwan_settings:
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
    for sdwan in context.config.network.sdwan_settings:
        for item in sdwan.zones:
            row = {
                "Zone Name": item.name,
                "Minimum SLA Members": item.minimum_sla_meet_members,
                "ADVPN Health Check": item.advpn_health_check,
                "ADVPN Select": item.advpn_select,
                "SLA Tie Break": item.service_sla_tie_break,
                "Additional Settings": _additional_settings(item, sheet_name="SD-WAN Zones"),
                "VDOM": sdwan.vdom,
            }
            _overlay_safe_raw(row, row["Additional Settings"], headers)
            _add_analysis_status(row, context, vdom=sdwan.vdom, names=(item.name,))
            yield row


def _sdwan_member_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    for sdwan in context.config.network.sdwan_settings:
        topology_context = context.derived.topology_context
        for item in sdwan.members:
            evidence = sdwan_member_values(
                context.config,
                context.derived.topology,
                sdwan,
                item,
                topology_context=topology_context,
            )
            row = {
                "ID": item.seq_num,
                "Interface": item.interface,
                "Zone": item.zone,
                "Effective Zone": evidence["effective_zone"],
                "Zone Resolution": evidence["zone_resolution"],
                "Link Type": evidence["link_type"],
                "Interface Resolution": evidence["interface_resolution"],
                "Addressing Mode": evidence["addressing_mode"],
                "Interface Alias": evidence["interface_alias"],
                "VPN Underlay": evidence["vpn_underlay"],
                "Estimated Upload (kbps)": evidence["estimated_upstream_bandwidth"],
                "Estimated Download (kbps)": evidence["estimated_downstream_bandwidth"],
                "Volume Ratio": item.volume_ratio,
                "IPv6 Gateway": item.gateway6,
                "IPv6 Source": item.source6,
                "Preferred Source": item.preferred_source,
                "IPv6 Priority": item.priority6,
                "Transport Group": item.transport_group,
                "Spillover (kbps)": item.spillover_threshold,
                "Ingress Spillover (kbps)": item.ingress_spillover_threshold,
                "Gateway": item.gateway,
                "Source": item.source,
                "Cost": item.cost,
                "Weight": item.weight,
                "Priority": item.priority,
                "Status": item.status,
                "Additional Settings": _additional_settings(item, sheet_name="SD-WAN Members"),
                "VDOM": sdwan.vdom,
                "Physical Interfaces": evidence["physical_interfaces"],
                "Aggregate": evidence["aggregate"],
                "Source Explicit Fields": sorted(item.explicit_fields),
            }
            _overlay_safe_raw(row, row["Additional Settings"], headers)
            _add_analysis_status(row, context, vdom=sdwan.vdom, names=(item.interface, item.seq_num), domains=('sdwan_member',))
            yield row


def _sdwan_health_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    for sdwan in context.config.network.sdwan_settings:
        topology_context = context.derived.topology_context
        for item in sdwan.health_checks:
            evidence = sdwan_health_values(sdwan, item, topology_context=topology_context)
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
                "Latency (ms)": evidence["latency"],
                "Jitter (ms)": evidence["jitter"],
                "Packet Loss (%)": evidence["packetloss"],
                "SLA Target Count": evidence["sla_target_count"],
                "Resolved Members": evidence["resolved_members"],
                "Detection Mode": item.detect_mode,
                "Source": item.source,
                "Additional Settings": _additional_settings(item, sheet_name="SD-WAN Health Checks"),
                "VDOM": sdwan.vdom,
            }
            _overlay_safe_raw(row, row["Additional Settings"], headers)
            _add_analysis_status(row, context, vdom=sdwan.vdom, names=(item.name,))
            yield row


def _sdwan_rule_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    for sdwan in context.config.network.sdwan_settings:
        topology_context = context.derived.topology_context
        sdwan_index = topology_context.sdwan_index(sdwan) if topology_context is not None else None
        for order, item in enumerate(sdwan.services, 1):
            evidence = sdwan_rule_values(
                sdwan,
                item,
                order,
                context.derived.topology.fortios_version,
                topology_context=topology_context,
            )
            row = {
                "ID": item.id,
                "Name": item.name,
                "Status": item.status,
                "Mode": item.mode,
                "Source Order": evidence["source_order"],
                "Steering Strategy": evidence["steering_strategy"],
                "Mode Origin": evidence["mode_origin"],
                "Mode Reference": evidence["mode_reference"],
                "Resolved Members": evidence["resolved_members"],
                "Hash Mode": item.hash_mode,
                "SLA Compare Method": item.sla_compare_method,
                "Link Cost Threshold": item.link_cost_threshold,
                "Hold Down Time": item.hold_down_time,
                "Address Mode": item.addr_mode,
                "Source Negate": item.src_negate,
                "Destination Negate": item.dst_negate,
                "IPv6 Source": item.src6,
                "IPv6 Destination": item.dst6,
                "Start Source Port": item.start_src_port,
                "End Source Port": item.end_src_port,
                "Tie Break": item.tie_break,
                "SLA Stickiness": item.sla_stickiness,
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
                    f"{sla.health_check} #{sla.id}: {resolve_sdwan_service_sla(sdwan, sla, index=sdwan_index)[0]}"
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
    for sdwan in context.config.network.sdwan_settings:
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


def _traffic_shaper_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context, context.config.network.traffic_shapers, headers,
        {"Name": "name", "Guaranteed Bandwidth": "guaranteed_bandwidth", "Maximum Bandwidth": "maximum_bandwidth", "Bandwidth Unit": "bandwidth_unit", "Priority": "priority", "Per-Policy": "per_policy", "DiffServ": "diffserv", "DSCP Marking Method": "dscp_marking_method", "VDOM": "vdom"},
        domains=("traffic_shaper",),
    )


def _ldb_monitor_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context, context.config.nat.ldb_monitors, headers,
        {"Name": "name", "Type": "type", "Interval": "interval", "Timeout": "timeout", "Retry": "retry", "Port": "port", "Source IP": "src_ip", "HTTP Get": "http_get", "HTTP Match": "http_match", "VDOM": "vdom"},
        domains=("ldb_monitor",),
    )

def _central_snat_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    # Central SNAT is independent of firewall-policy SNAT. Source and derived
    # sequences are generated from the same immutable config.
    for order, rule in enumerate(context.config.nat.central_snat_rules):
        derived = context.derived.central_nat[order] if order < len(context.derived.central_nat) else None
        row = {"Rule #": rule.policy_id, "Source Order": order + 1, "VDOM": rule.vdom,
               "Address Family": rule.type, "Source Interface": rule.srcintf, "Destination Interface": rule.dstintf,
               "Original Addresses": rule.orig_addr, "Original IPv6 Addresses": rule.orig_addr6,
               "Destination Addresses": rule.dst_addr, "Destination IPv6 Addresses": rule.dst_addr6,
               "IP Pools": rule.nat_ippool, "IPv6 Pools": rule.nat_ippool6, "Protocol": rule.protocol,
               "Original Port": rule.orig_port, "Destination Port": rule.dst_port, "Translated Port": rule.nat_port,
               "Port Preserve": rule.port_preserve, "NAT": rule.nat, "NAT46": rule.nat46, "NAT64": rule.nat64,
               "Status": rule.status, "Derived Translation": derived.translation_type if derived else None,
               "NAT Applicability": derived.applicability if derived else "Unverified",
               "Review Reasons": derived.issues if derived else (), "Comments": rule.comments,
               "Source Explicit Fields": sorted(rule.explicit_fields),
               "Additional Settings": _additional_settings(rule, sheet_name="Central SNAT")}
        yield row


def _sdwan_reference_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    from fwmigrate.source_reporting.object_relationships import fortigate_owner_id
    from fwmigrate.source_reporting.policy_relationships import fortigate_sdwan_consumers

    for index, sdwan in enumerate(context.config.network.sdwan_settings):
        for edge in fortigate_sdwan_consumers(
            context.config, context.derived.references, fortigate_owner_id("sdwan", sdwan, index),
        ):
            yield {
                "Zone": edge.get("zone"), "Member ID": edge.get("member"),
                "Referenced Configuration": edge["name"], "Relationship": edge["category"],
                "Field": edge["field"], "Resolution": edge["status"], "Evidence": edge["reason"],
                "VDOM": edge["scope"],
            }


def _sdwan_topology_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    from fwmigrate.source_reporting.object_relationships import fortigate_owner_id

    for index, sdwan in enumerate(context.config.network.sdwan_settings):
        owner_id = fortigate_owner_id("sdwan", sdwan, index)
        for row in sdwan_topology_rows(context.config, context.derived, sdwan, owner_id):
            yield {
                "Node": row["name"], "Type": row["kind"], "Relationship": row["relationship"],
                "IP / prefix": row.get("ip"), "Gateway": row.get("gateway"),
                "Resolution": row["resolution"], "Evidence": row["evidence"],
                "Depth": row["depth"], "Node ID": row["id"], "Parent ID": row["parent_id"],
                "VDOM": row["vdom"],
            }
