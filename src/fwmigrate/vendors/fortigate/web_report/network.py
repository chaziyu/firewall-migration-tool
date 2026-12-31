"""Network, routing, SD-WAN, NAT pool/VIP, DHCP, and switch web report builders for FortiGate."""

from __future__ import annotations

from typing import Any

from fwmigrate.vendors.fortigate.model.address_families import (
    ipv4_dhcp_servers,
    ipv4_ip_pools,
    ipv4_vip_groups,
    ipv4_vips,
    ipv6_dhcp_servers,
    ipv6_ip_pools,
    ipv6_vip_groups,
    ipv6_vips,
)
from fwmigrate.source_reporting.object_relationships import fortigate_owner_id
from ..derived import DerivedViews
from ..exposure_context import ExposureContext
from ..model.config import FortiGateConfig
from ..model.routing.static_route import static_route_report_values
from ..relationships.references import ReferenceKind
from ..relationships.references.ipam import build_ipam_pool_index, resolve_ipam_pool
from ..relationships.references.internet_service import resolve_internet_service_name
from ..relationships.references.resolver import resolve_scoped_reference
from ..relationships.references.rules.switching import resolve_switch_8021x_refs
from ..relationships.topology.sdwan import resolve_sdwan_service_sla
from ..reporting.network import sdwan_health_values, sdwan_member_values, sdwan_rule_values
from ..reporting.topology import sdwan_topology_rows
from ..relationships.vip_consumers import vip_policy_references
from ..transform.nat import nat_modes
from ..validation.index import ValidationIssueIndex
from .sections import _managed_switch_port_rows
from .shared import _messages, _review, _source_details, _source_rows

_INTERFACE_EXTRA_FIELDS = (
    "mtu", "tcp_mss", "distance", "priority", "ha_priority", "min_links",
    "weight", "snmp_index", "link_up_delay", "link_down_delay",
    "dhcp_renew_time", "defaultgw", "lacp_mode", "lacp_speed",
    "aggregate_type", "management_ip", "dhcp_relay_ip",
    "estimated_upstream_bandwidth", "estimated_downstream_bandwidth",
)


_INTERFACE_DETAIL_FIELDS = frozenset({
    "alias", "description", "mode", "dedicated_to", "mtu_override", "dhcp_relay_service",
    "allowaccess", "vlanid", "vrf", "secondary_ips", "members", "ipv6",
    "cli_scope", "cli_vdom", "unset_fields",
    "remote_ip", "ike_saml_server", "netflow_sampler", "speed", "src_check", "secondary_ip",
    "ip_managed_by_fortiipam", "fortilink", "fortilink_split_interface",
    "fortilink_neighbor_detect", "fortilink_backup_link",
    "auto_auth_extension_device", "lacp_mode", "lacp_speed", "min_links",
    "estimated_upstream_bandwidth", "estimated_downstream_bandwidth",
})


def _ipam_rows(config: FortiGateConfig, derived: DerivedViews) -> list[dict[str, Any]]:
    rows = []
    relationship_context = derived.relationship_context
    for item in config.network.ipam_settings:
        pool_index = (
            relationship_context.ipam_pool_index(item)
            if relationship_context is not None
            else build_ipam_pool_index(item)
        )
        rows.append(
            {
                **_source_details(item),
                "rules": [
                    {
                        **_source_details(rule),
                        "pool_resolution": resolve_ipam_pool(
                            item, rule.pool, index=pool_index
                        ),
                    }
                    for rule in item.rules
                ],
            }
        )
    return rows


def build_network_sections(
    config: FortiGateConfig,
    derived: DerivedViews,
    issue_index: ValidationIssueIndex,
) -> dict[str, Any]:
    """Build interface, routing, SD-WAN, VIP/IP pool, DHCP, and switch sections."""
    interfaces = []
    exposure_context = ExposureContext(config)
    for interface_index, item in enumerate(config.network.interfaces):
        top = derived.topology.interfaces[interface_index] if interface_index < len(derived.topology.interfaces) else None
        source = _source_details(item, allowed_fields=_INTERFACE_DETAIL_FIELDS)
        ingress_reason = exposure_context.ingress_reason(item)
        extra_settings = source.get("additional_settings") or {}
        extra_projected = {field: extra_settings.get(field) for field in _INTERFACE_EXTRA_FIELDS}
        interfaces.append(
            {
                **source,
                **extra_projected,
                "name": item.name,
                "object_id": fortigate_owner_id("interfaces", item, interface_index),
                "vdom": item.vdom,
                "ip": item.ip,
                "ipv6_address": item.ipv6.ip6_address if item.ipv6 else None,
                "type": item.type,
                "kind": top.kind if top else None,
                "role": item.role,
                "parent": top.parent if top else item.interface,
                "hierarchy_parent": top.hierarchy_parent if top else None,
                "relationship_type": top.relationship_type if top else None,
                "fortilink_role": top.fortilink if top else "unknown",
                "fortilink": item.fortilink,
                "fortilink_split_interface": item.fortilink_split_interface,
                "fortilink_neighbor_detect": item.fortilink_neighbor_detect,
                "fortilink_backup_link": item.fortilink_backup_link,
                "auto_auth_extension_device": item.auto_auth_extension_device,
                "lacp_mode": item.lacp_mode,
                "lacp_speed": item.lacp_speed,
                "min_links": item.min_links,
                "hierarchy_parent_index": top.hierarchy_parent_index if top else None,
                "security_zone": (
                    (top.security_zones[0] if len(top.security_zones) == 1 else list(top.security_zones))
                    if top
                    else None
                ),
                "sdwan_zone": (
                    (top.sdwan_zones[0] if len(top.sdwan_zones) == 1 else list(top.sdwan_zones))
                    if top
                    else None
                ),
                "topology_issues": list(top.issues) if top else [],
                "status": item.status,
                "trace_ingress": {"eligible": ingress_reason is None, "reason": ingress_reason},
                "aggregate": top.aggregate if top else None,
                "physical_interfaces": list(top.physical_interfaces) if top else [],
                "topology_path": list(top.path) if top else [],
                "members": list(top.members) if top else source["members"],
                "review": _review(
                    top.issues if top else (),
                    _messages(
                        issue_index,
                        vdom=item.vdom,
                        names=(item.name,),
                        domains=("interface", "interface_topology"),
                    ),
                ),
            }
        )

    routes = [
        {
            "route_id": item.seq_num,
            "object_id": fortigate_owner_id("routes", item, i),
            "vdom": item.vdom,
            "address_family": item.address_family,
            "destination_address": item.dstaddr,
            "configured_destination": item.dst,
            "configured_gateway": item.gateway,
            "configured_device": item.device,
            "vrf": item.vrf,
            "sdwan_zone": item.sdwan_zone,
            "blackhole": item.blackhole,
            "dynamic_gateway": item.dynamic_gateway,
            "preferred_source": item.preferred_source,
            "source_selector": item.src,
            **static_route_report_values(item, config),
            "review": _review(
                _messages(
                    issue_index,
                    vdom=item.vdom,
                    names=(item.seq_num,),
                    domains=("static_route", "static_route6"),
                )
            ),
        }
        for i, item in enumerate(config.routing.static_routes)
    ]

    sdwan_rows = _source_rows(
        config.network.sdwan_settings,
        ("vdom", "status", "load_balance_mode", "zones", "members", "health_checks", "services"),
    )
    for i, (source, sdwan) in enumerate(zip(sdwan_rows, config.network.sdwan_settings)):
        topology_context = derived.topology_context
        sdwan_index = topology_context.sdwan_index(sdwan) if topology_context is not None else None
        source["object_id"] = fortigate_owner_id("sdwan", sdwan, i)
        source["topology_rows"] = sdwan_topology_rows(config, derived, sdwan, source["object_id"])
        for member_row, member in zip(source.get("members") or (), sdwan.members):
            member_row.update(sdwan_member_values(
                config, derived.topology, sdwan, member, topology_context=topology_context,
            ))
        for health_row, health in zip(source.get("health_checks") or (), sdwan.health_checks):
            health_row.update(sdwan_health_values(sdwan, health, topology_context=topology_context))
            health_row["review"] = _review(
                _messages(issue_index, vdom=sdwan.vdom, names=(health.name,), domains=("sdwan_health_check",))
            )
        for order, (rule_row, rule) in enumerate(zip(source.get("services") or (), sdwan.services), 1):
            rule_row.update(sdwan_rule_values(
                sdwan, rule, order, derived.topology.fortios_version,
                topology_context=topology_context,
            ))
            rule_row["internet_service_resolution"] = {
                name: resolve_internet_service_name(derived.references, vdom=sdwan.vdom, name=name)[0]
                for name in rule.internet_service_name or ()
            }
            rule_row["review"] = _review(
                _messages(issue_index, vdom=sdwan.vdom, names=(rule.id,), domains=("sdwan_rule",))
            )
            for sla_row, sla in zip(rule_row.get("sla") or (), rule.sla):
                status, target = resolve_sdwan_service_sla(sdwan, sla, index=sdwan_index)
                sla_row["resolution_status"] = status
                sla_row["target"] = _source_details(target) if target is not None else None

    vip_items = (*ipv4_vips(config), *ipv6_vips(config))
    vip_rows = _source_rows(
        vip_items,
        (
            "name", "vdom", "address_family", "type", "status", "extip", "extaddr", "extintf",
            "mappedip", "mapped_addr", "portforward", "portmapping_type", "protocol", "extport", "mappedport",
            "arp_reply", "nat_source_vip", "service", "ldb_method", "server_type", "monitor",
            "nat64", "nat66", "ndp_reply", "ipv4_mappedip", "ipv4_mappedport", "comment", "realservers",
        ),
    )
    vip_references = vip_policy_references(config, derived.references, derived.relationship_context)
    modes = (derived.transformation_context.nat_modes
             if derived.transformation_context is not None else nat_modes(config, derived.effective_values))
    for i, (item, row) in enumerate(zip(vip_items, vip_rows)):
        row["object_id"] = fortigate_owner_id("vips", item, i)
        scope = item.vdom or "root"
        ids = vip_references.get((scope, item.address_family, item.name), ())
        row["vip_policy_ids"] = list(ids)
        row["vip_reference_status"] = ("Central NAT: policy reference not required" if modes.get(scope) == "Central NAT" and item.address_family == "ipv4" else
                                       "Referenced" if ids else "No resolved policy reference")

    pool_items = (*ipv4_ip_pools(config), *ipv6_ip_pools(config))
    group_items = (*ipv4_vip_groups(config), *ipv6_vip_groups(config))
    pool_rows = _source_rows(pool_items, (
        "name", "vdom", "address_family", "type", "startip", "endip", "source_startip", "source_endip",
        "startport", "endport", "associated_interface", "arp_reply", "arp_intf", "permit_any_host",
        "nat64", "add_nat64_route", "nat46", "add_nat46_route", "exclude_ip", "comments",
    ))
    group_rows = _source_rows(group_items, ("name", "vdom", "address_family", "interface", "members", "comments"))
    for section, items, report_rows in (("ip_pools", pool_items, pool_rows), ("vip_groups", group_items, group_rows)):
        for i, (item, row) in enumerate(zip(items, report_rows)):
            row["object_id"] = fortigate_owner_id(section, item, i)

    return {
        "interfaces": interfaces,
        "routes": routes,
        "zones": [
            {**row, "object_id": fortigate_owner_id("zones", item, i)}
            for i, (item, row) in enumerate(zip(
                config.network.zones, _source_rows(config.network.zones, ("name", "vdom", "members", "description", "intrazone"))
            ))
        ],
        "sdwan": sdwan_rows,
        "vips": vip_rows,
        "ip_pools": pool_rows,
        "vip_groups": group_rows,
        "dhcp_servers": _source_rows(
            ipv4_dhcp_servers(config),
            (
                "id", "vdom", "interface", "status", "server_type", "ip_mode", "default_gateway",
                "ntp_service", "ntp_server1", "ntp_server2", "ntp_server3", "vci_match", "vci_string",
                "netmask", "lease_time", "dns_service", "dns_server1", "dns_server2", "dns_server3",
                "dns_server4", "timezone_option", "timezone", "relay_agent", "ip_ranges", "exclude_ranges",
                "reserved_addresses",
            ),
        ),
        "dhcp6_servers": [{key: value for key, value in _source_details(item).items() if key != "address_family"}
                          for item in ipv6_dhcp_servers(config)],
        "virtual_switches": [_source_details(item) for item in config.switching.virtual_switches],
        "physical_switches": [_source_details(item) for item in config.switching.physical_switches],
        "router_bgp": [_source_details(item) for item in config.routing.bgp_settings],
        "router_ospf": [_source_details(item) for item in config.routing.ospf_settings],
        "router_ospf6": [_source_details(item) for item in config.routing.ospf_ipv6_settings],
        "router_rip": [_source_details(item) for item in config.routing.rip_settings],
        "policy_routes": [_source_details(item) for item in config.routing.policy_routes],
        "prefix_lists": [_source_details(item) for item in config.routing.prefix_lists],
        "route_maps": [_source_details(item) for item in config.routing.route_maps],
        "aspath_lists": [_source_details(item) for item in config.routing.as_path_lists],
        "community_lists": [_source_details(item) for item in config.routing.community_lists],
        "router_multicast": [_source_details(item) for item in config.routing.router_multicast],
        "system_ipam": _ipam_rows(config, derived),
        "system_netflow": [_source_details(item) for item in config.logging.netflow_settings],
        "managed_switches": [_source_details(item) for item in config.switching.managed_switches],
        "managed_switch_ports": _managed_switch_port_rows(config, derived),
        "managed_switch_relationships": [
            {
                "source_id": edge.source_id,
                "relationship_type": edge.relationship_type,
                "configured_name": edge.configured_name,
                "target_id": edge.target_id,
                "resolution": edge.resolution,
                "evidence": edge.evidence,
                "fortilink_interface": edge.fortilink_interface,
                "target_vlan_id": edge.target_vlan_id,
                "operational_status": edge.operational_status,
                "vdom": edge.vdom,
            }
            for edge in derived.managed_switch_topology.edges
        ],
        "fortilink_settings": [
            {
                **_source_details(item),
                "fortilink_interface_resolution": (
                    "Scope not established"
                    if item.vdom is None
                    else resolve_scoped_reference(
                        derived.references,
                        kind=ReferenceKind.INTERFACE,
                        vdom=item.vdom,
                        name=item.fortilink,
                    )[0]
                ),
                "relationship_evidence": "explicit switch-controller fortilink-settings binding",
            }
            for item in config.switching.fortilink_settings
        ],
        "switch_port_policies": [_source_details(item) for item in config.switching.switch_port_policies],
        "switch_8021x_policies": [
            {**_source_details(item), "reference_resolution": resolve_switch_8021x_refs(derived.references, item)}
            for item in config.switching.switch_8021x_policies
        ],
        "switch_local_access_policies": [_source_details(item) for item in config.switching.switch_local_access_policies],
        "switch_lldp_profiles": [_source_details(item) for item in config.switching.switch_lldp_profiles],
        "switch_qos_policies": [_source_details(item) for item in config.switching.switch_qos_policies],
        "switch_vlan_policies": [_source_details(item) for item in config.switching.switch_vlan_policies],
    }
