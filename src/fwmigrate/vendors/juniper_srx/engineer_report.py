"""Engineer-facing Junos configuration projections (no source mutation or defaults)."""

from typing import Any


DEFERRED_ENGINEER_SECTIONS = frozenset({"juniper_firewall_filters", "juniper_nat_pools", "juniper_dhcp_pools"})


def engineer_section_counts(config: Any) -> dict[str, int]:
    counts = dict.fromkeys(DEFERRED_ENGINEER_SECTIONS, 0)
    for context in config.iter_contexts():
        counts["juniper_firewall_filters"] += sum(len(item.terms) for item in context.firewall_filters.values())
        counts["juniper_nat_pools"] += len(context.nat.source_pools) + len(context.nat.destination_pools)
        counts["juniper_dhcp_pools"] += sum(len(item.families) for item in context.dhcp.address_assignment_pools.values())
    return counts


def build_engineer_sections(config: Any, project, *, defer_details: bool = False,
                            only: str | None = None) -> dict[str, list[dict]]:
    sections: dict[str, list[dict]] = {}

    def wants(section):
        return (only is None or only == section) and (not defer_details or section not in DEFERRED_ENGINEER_SECTIONS)

    def add(section, scope, name, **values):
        if not wants(section):
            return
        sections.setdefault(section, []).append({"scope": scope, "name": name, **project(values)})

    for context in config.iter_contexts():
        scope = context.name if context.context_type == "root" else f"{context.context_type} {context.name}"
        if wants("zones"):
            for zone in context.zones.values():
                add("zones", scope, zone.name, interfaces=zone.interfaces, screen=zone.screen,
                    host_inbound_system_services=zone.host_inbound_system_services,
                    host_inbound_system_services_exclusions=zone.host_inbound_system_services_exclusions,
                    host_inbound_protocols=zone.host_inbound_protocols,
                    host_inbound_protocol_exclusions=zone.host_inbound_protocol_exclusions,
                    interface_host_inbound=zone.interface_host_inbound,
                    disabled_host_inbound=zone.disabled_host_inbound, description=zone.description)
        if wants("vlans"):
            for vlan in context.vlans.values():
                add("vlans", scope, vlan.name, vlanid=vlan.vlan_id, members=vlan.members)
        if wants("juniper_address_books"):
            for book in context.address_books.values():
                add("juniper_address_books", scope, book.name, attached_zones=book.attached_zones,
                    address_count=len(book.addresses), address_set_count=len(book.address_sets),
                    description=book.description)
        if wants("routing_instances"):
            for instance in context.routing_instances.values():
                add("routing_instances", scope, instance.name, instance_type=instance.instance_type,
                    interfaces=instance.interfaces, route_distinguisher=instance.route_distinguisher,
                    import_policies=instance.import_policies, export_policies=instance.export_policies)
        if wants("prefix_lists"):
            for prefix in context.prefix_lists.values():
                add("prefix_lists", scope, prefix.name, entries=prefix.entries)
        if wants("juniper_firewall_filters"):
            for filt in context.firewall_filters.values():
                for term in filt.terms:
                    add("juniper_firewall_filters", scope, term.name, filter_name=filt.name, family=filt.family,
                        source_order=term.source_order, matches=term.matches, actions=term.actions,
                        from_conditions=term.from_conditions)
        if wants("juniper_nat_pools"):
            for pool in (*context.nat.source_pools.values(), *context.nat.destination_pools.values()):
                add("juniper_nat_pools", scope, pool.name, translation_type=pool.nat_type,
                    addresses=pool.addresses, address_ranges=pool.address_ranges,
                    ports=pool.ports, routing_instance=pool.routing_instance, options=pool.options)
        if wants("juniper_nat_proxy"):
            for kind, entries in (("ARP", context.nat.proxy_arp), ("NDP", context.nat.proxy_ndp)):
                for index, item in enumerate(entries, 1):
                    add("juniper_nat_proxy", scope, f"{kind} {index}", type=kind, source_statement=item.get("raw"))
        if wants("dhcp_servers"):
            for group in context.dhcp.local_servers.values():
                add("dhcp_servers", scope, group.name, routing_instance=group.routing_instance,
                    family=group.family, interfaces=group.interfaces, options=group.options)
        if wants("juniper_dhcp_relay"):
            for group in context.dhcp.relay_groups.values():
                add("juniper_dhcp_relay", scope, group.name, routing_instance=group.routing_instance,
                    interfaces=group.interfaces, server_groups=group.server_groups)
        if wants("juniper_dhcp_pools"):
            for pool in context.dhcp.address_assignment_pools.values():
                for family in pool.families.values():
                    add("juniper_dhcp_pools", scope, pool.name, routing_instance=pool.routing_instance,
                        family=family.name, linked_pool=pool.linked_pool, ranges=family.ranges,
                        hosts=family.hosts, routers=family.dhcp_attributes.router,
                        name_servers=family.dhcp_attributes.name_servers, lease_time=family.dhcp_attributes.lease_time)
        if wants("juniper_access_profiles") or wants("juniper_firewall_users"):
            for profile in context.access_profiles.values():
                add("juniper_access_profiles", scope, profile.name, clients=list(profile.clients))
                for client in profile.clients.values():
                    if client.firewall_user is not None:
                        add("juniper_firewall_users", scope, client.name, access_profile=profile.name,
                            client_groups=client.client_groups,
                            password_configured=client.firewall_user.password_configured)
        if wants("ike_gateways"):
            for gateway in context.vpn.ike_gateways.values():
                add("ike_gateways", scope, gateway.name, address=gateway.address,
                    external_interface=gateway.external_interface, ike_policy=gateway.ike_policy,
                    version=gateway.version, local_address=gateway.local_address,
                    nat_traversal=gateway.nat_traversal, dpd=gateway.dpd)
        for key, items, attrs in (
            ("juniper_ike_policies", context.vpn.ike_policies, ("mode", "proposal_set", "proposals", "certificate_reference")),
            ("juniper_ike_proposals", context.vpn.ike_proposals, ("authentication_method", "dh_group", "authentication_algorithm", "encryption_algorithm", "lifetime_seconds")),
            ("juniper_ipsec_policies", context.vpn.ipsec_policies, ("proposal_set", "proposals", "pfs_group")),
            ("juniper_ipsec_proposals", context.vpn.ipsec_proposals, ("protocol", "authentication_algorithm", "encryption_algorithm", "lifetime_seconds", "lifetime_kilobytes")),
            ("juniper_remote_access", context.remote_access.profiles, ("access_profile", "client_config", "ipsec_vpn", "multi_access")),
            ("juniper_screens", context.screens, ("options",)),
            ("juniper_ssl_proxy", context.ssl_proxy_profiles, ("references",)),
            ("juniper_security_intelligence", context.security_intelligence_profiles, ("feeds", "actions")),
            ("juniper_apbr_path_groups", context.apbr.destination_path_groups, ("probe_routing_instance", "overlay_paths")),
            ("juniper_apbr_sla_rules", context.apbr.sla_rules, ("metrics_profile", "active_probe_params", "passive_probe_params", "multipath_rule", "switch_idle_time")),
        ):
            if not wants(key):
                continue
            for item in items.values():
                add(key, scope, item.name, **{attr: getattr(item, attr) for attr in attrs})
        if wants("juniper_traffic_selectors"):
            for vpn in context.vpn.ipsec_vpns.values():
                for selector in vpn.traffic_selectors.values():
                    add("juniper_traffic_selectors", scope, selector.name, vpn=vpn.name,
                        local_ip=selector.local_ip, remote_ip=selector.remote_ip,
                        protocol=selector.protocol, local_port=selector.local_port,
                        remote_port=selector.remote_port, terms=selector.terms)
        cluster = context.chassis_cluster
        if wants("juniper_chassis_cluster"):
            if cluster.cluster_id is not None or cluster.nodes or cluster.redundancy_groups or cluster.fabric_interfaces or cluster.control_links:
                add("juniper_chassis_cluster", scope, "Chassis cluster", cluster_id=cluster.cluster_id,
                    nodes=cluster.nodes, fabric_interfaces=cluster.fabric_interfaces, control_links=cluster.control_links)
        if wants("juniper_redundancy_groups"):
            for group in cluster.redundancy_groups.values():
                add("juniper_redundancy_groups", scope, group.group_id, nodes=group.nodes,
                    interface_monitors=group.interface_monitors, ip_monitoring=group.ip_monitoring,
                    preempt=group.preempt, hold_down_interval=group.hold_down_interval)

    if wants("system_dns"):
        for server in config.name_servers:
            add("system_dns", "root", server.server, routing_instance=server.routing_instance,
                source_interface=server.source_interface)
    if wants("system_ntp"):
        for server in config.ntp.servers:
            add("system_ntp", "root", server.address, role=server.role, preferred=server.preferred,
                routing_instance=server.routing_instance)
    for key, items in (("radius_servers", config.radius_servers), ("tacacs_servers", config.tacplus_servers)):
        for server in items.values():
            add(key, "root", server.name)
    if wants("certificates"):
        for item in config.pki.certificates.values():
            add("certificates", "root", item.name, certificate_id=item.certificate_id, ca_profile=item.ca_profile)
    if wants("syslog_settings"):
        for name, settings in config.syslog.destinations.items():
            add("syslog_settings", "root", name, settings=settings)
    if wants("syslog_settings"):
        for name, settings in config.syslog.files.items():
            add("syslog_settings", "root", name, settings=settings)
    if defer_details:
        for key in DEFERRED_ENGINEER_SECTIONS:
            sections.setdefault(key, [])
    return sections
