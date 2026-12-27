"""PAN-OS CLI hierarchies for the FortiGate to PAN-OS migration pair."""

from ..target.profile import vpn_lifetime_unit


def ike_crypto_profile(item):
    unit, value = vpn_lifetime_unit(item.lifetime_seconds)
    base = ("device_pre", "network", "ike", "crypto-profiles", "ike-crypto-profiles", item.target_name)
    return [(*base, "encryption", "[", *item.encryption, "]"),
            (*base, "hash", "[", *item.hash_algorithms, "]"),
            (*base, "dh-group", "[", *item.dh_groups, "]"), (*base, "lifetime", unit, value)]


def ipsec_crypto_profile(item):
    unit, value = vpn_lifetime_unit(item.lifetime_seconds)
    base = ("device_pre", "network", "ike", "crypto-profiles", "ipsec-crypto-profiles", item.target_name)
    return [(*base, "esp", "encryption", "[", *item.encryption, "]"),
            (*base, "esp", "authentication", "[", *item.authentication, "]"),
            (*base, "dh-group", item.dh_group), (*base, "lifetime", unit, value)]


def management_profile(item):
    base = ('network', 'profiles', 'interface-management-profile', item.target_name)
    return [('device_pre', *base, protocol, 'yes' if protocol in item.protocols else 'no')
            for protocol in ('ping', 'https', 'ssh', 'snmp', 'http', 'telnet', 'http-ocsp',
                             'response-pages', 'userid-service', 'userid-syslog-listener-ssl', 'userid-syslog-listener-udp')
    ] + [('device_pre', *base, 'permitted-ip', network) for network in item.permitted_ips]


def address(item):
    base = ("vsys", "address", item.target_name or item.source_name)
    return [(*base, item.address_type, item.value)] + ([(*base, "description", item.description)]
                                                    if item.description is not None else [])



def address_group(item):
    base = ("vsys", "address-group", item.target_name or item.source_name)
    commands = []
    if item.members:
        commands.append((*base, "static", "[", *item.members, "]"))
    if item.description is not None:
        commands.append((*base, "description", item.description))
    return commands


def service(item):
    base = ("vsys", "service", item.target_name or item.source_name, "protocol", item.protocol)
    commands = [base]
    if item.destination_port:
        commands.append((*base, "port", item.destination_port))
    if item.source_port:
        commands.append((*base, "source-port", item.source_port))
    if item.description is not None:
        commands.append(("vsys", "service", item.target_name or item.source_name, "description", item.description))
    return commands


def service_group(item):
    if item.members:
        return [("vsys", "service-group", item.target_name or item.source_name, "members", "[", *item.members, "]")]
    return []


def schedule(item):
    name = item.target_name or item.source_name
    if item.schedule_type in {"weekly", "recurring"}:
        by_day = {}
        for day, start, end in item.weekly:
            by_day.setdefault(day, []).append(f"{start}-{end}")
        return [("vsys", "schedule", name, "schedule-type", "recurring")] + [
            ("vsys", "schedule", name, "schedule-type", "recurring", "weekly", day, "[", *ranges, "]")
            for day, ranges in by_day.items()
        ]
    if item.schedule_type == "daily":
        ranges = [f"{start}-{end}" for start, end in item.daily]
        return [("vsys", "schedule", name, "schedule-type", "recurring", "daily", "[", *ranges, "]")]
    if item.schedule_type in {"non-recurring", "one-time"}:
        ranges = [f"{start}-{end}" for start, end in item.non_recurring]
        return [("vsys", "schedule", name, "schedule-type", "non-recurring", "[", *ranges, "]")]
    return []


def interface(item):
    """Return ordered device/VSYS paths for one planned Layer 3 interface."""
    name = item.target_name or item.source_name
    commands = []
    if item.interface_family == "loopback":
        base = ("network", "interface", item.interface_family, "units", name)
        commands.append(("device_pre", *base))
        commands.extend(("device_pre", *base, "ip", address) for address in item.ipv4_addresses)
    elif item.parent:
        base = ("network", "interface", item.interface_family, item.parent, "layer3", "units", name)
        commands.append(("device_pre", *base))
        if item.tag is not None:
            commands.append(("device_pre", *base, "tag", item.tag))
        commands.extend(("device_pre", *base, "ip", address) for address in item.ipv4_addresses)
    else:
        base = ("network", "interface", item.interface_family, name, "layer3")
        commands.append(("device_pre", *base))
        commands.extend(("device_pre", *base, "ip", address) for address in item.ipv4_addresses)
    if item.management_profile:
        commands.append(('device_pre', *base, 'interface-management-profile', item.management_profile))
    commands.append(("vsys", "import", "network", "interface", "[", name, "]"))
    if item.aggregate_members:
        lacp = ("device_pre", "network", "interface", "aggregate-ethernet", name, "layer3", "lacp")
        commands.append((*lacp, "enable", "no" if item.lacp_mode == "static" else "yes"))
        if item.lacp_mode in {"active", "passive"}:
            commands.append((*lacp, "mode", item.lacp_mode))
        commands.extend(("device_pre", "network", "interface", "ethernet", member, "aggregate-group", name)
                        for member in item.aggregate_members)
    commands.append(("device_post", "network", "virtual-router", item.virtual_router,
                     "interface", "[", name, "]"))
    return commands


def zone(item):
    if item.interfaces:
        return [("vsys", "zone", item.target_name or item.source_name, "network", "layer3", "[", *item.interfaces, "]")]
    return []


def dhcp_server(item):
    base = ("network", "dhcp", "interface", item.interface or item.target_name, "server")
    commands = []
    if item.mode:
        commands.append(("device", *base, "mode", item.mode))
    if item.lease_type == "unlimited":
        commands.append(("device", *base, "option", "lease", "unlimited"))
    elif item.lease_type == "timeout" and item.lease_timeout is not None:
        commands.append(("device", *base, "option", "lease", "timeout", item.lease_timeout))
    for field, value in (
        (("option", "gateway"), item.gateway),
        (("option", "subnet-mask"), item.subnet_mask),
        (("option", "dns", "primary"), item.dns_primary),
        (("option", "dns", "secondary"), item.dns_secondary),
    ):
        if value:
            commands.append(("device", *base, *field, value))
    if item.ip_pools:
        commands.append(("device", *base, "ip-pool", "[", *item.ip_pools, "]"))
    return commands


def ike_gateway_candidate(item):
    """Non-secret target paths for a validated, held gateway. Never export directly."""
    base = ("device", "network", "ike", "gateway", item.target_name)
    version = {"1": "ikev1", "2": "ikev2"}[item.ike_version]
    paths = [
        (*base, "disabled", "yes"),
        (*base, "peer-address", item.peer_type, item.peer_address),
        (*base, "local-address", "interface", item.interface),
        (*base, "protocol", "version", version),
        (*base, "protocol", version, "ike-crypto-profile", item.crypto_profile),
        (*base, "protocol", version, "dpd", "enable", "yes" if item.dead_peer_detection else "no"),
        (*base, "protocol-common", "nat-traversal", "enable", "yes" if item.nat_traversal else "no"),
        (*base, "protocol-common", "fragmentation", "enable", "yes" if item.fragmentation else "no"),
    ]
    if item.local_address:
        paths.append((*base, "local-address", "ip", item.local_address))
    if version == "ikev1":
        paths.append((*base, "protocol", version, "exchange-mode", item.exchange_mode))
    return paths


def ipsec_tunnel_candidate(item):
    """Non-secret target paths for a validated, held tunnel. Never export directly."""
    base = ("device", "network", "tunnel", "ipsec", item.target_name)
    paths = [
        (*base, "disabled", "yes"),
        (*base, "ipsec-mode", "tunnel"),
        (*base, "tunnel-interface", item.interface),
        (*base, "anti-replay", "yes" if item.replay else "no"),
        (*base, "auto-key", "ike-gateway", item.ike_gateway),
        (*base, "auto-key", "ipsec-crypto-profile", item.crypto_profile),
    ]
    for proxy in item.proxy_ids:
        prefix = (*base, "auto-key", "proxy-id", proxy.name)
        paths.extend(((*prefix, "local", proxy.local), (*prefix, "remote", proxy.remote)))
        protocol = {0: "any", 6: "tcp", 17: "udp"}[proxy.protocol]
        paths.append((*prefix, "protocol", protocol))
        if protocol != "any":
            paths.extend(((*prefix, "protocol", protocol, "local-port", proxy.local_port),
                          (*prefix, "protocol", protocol, "remote-port", proxy.remote_port)))
    return paths


def static_route(item):
    if item.disabled or item.priority is not None:
        return []
    base = ("network", "virtual-router", item.virtual_router, "routing-table", "ip", "static-route", item.target_name or item.source_name)
    commands = [("device", *base, "destination", item.destination)]
    if item.interface:
        commands.append(("device", *base, "interface", item.interface))
    if item.nexthop_type == "discard":
        commands.append(("device", *base, "nexthop", "discard"))
    elif item.nexthop_type == 'none':
        commands.append(('device', *base, 'nexthop', 'none'))
    elif item.nexthop:
        commands.append(("device", *base, "nexthop", item.nexthop_type or "ip-address", item.nexthop))
    if item.admin_distance is not None:
        commands.append(("device", *base, "admin-dist", item.admin_distance))
    return commands


def security_rule(item):
    base = ("rulebase", "security", "rules", item.target_name or item.source_name)
    commands = [("vsys", *base, key, "[", *values, "]") for key, values in (("from", item.from_zones), ("to", item.to_zones), ("source", item.sources), ("destination", item.destinations), ("service", item.services))]
    if item.applications: commands.append(("vsys", *base, "application", "[", *item.applications, "]"))
    if item.source_users: commands.append(('vsys', *base, 'source-user', '[', *item.source_users, ']'))
    if item.schedule: commands.append(("vsys", *base, "schedule", item.schedule))
    if item.negate_source: commands.append(("vsys", *base, "negate-source", "yes"))
    if item.negate_destination: commands.append(("vsys", *base, "negate-destination", "yes"))
    if item.disabled: commands.append(("vsys", *base, "disabled", "yes"))
    if item.description: commands.append(("vsys", *base, "description", item.description))
    if item.action: commands.append(("vsys", *base, "action", item.action))
    if item.log_start is not None: commands.append(("vsys", *base, "log-start", item.log_start))
    if item.log_end is not None: commands.append(("vsys", *base, "log-end", item.log_end))
    if item.profile_group: commands.append(('vsys', *base, 'profile-setting', 'group', '[', item.profile_group, ']'))
    return commands


def nat_rule(item):
    base = ("rulebase", "nat", "rules", item.target_name or item.source_name)
    commands = [("vsys", *base, "nat-type", "ipv4")]
    commands += [("vsys", *base, key, "[", *values, "]") for key, values in (("from", item.from_zones), ("to", item.to_zones), ("source", item.source_addresses), ("destination", item.destination_addresses)) if values]
    if item.service: commands.append(("vsys", *base, "service", item.service))
    if item.to_interface: commands.append(("vsys", *base, "to-interface", item.to_interface))
    if item.source_translation_type:
        path = (*base, "source-translation", item.source_translation_type)
        if item.source_interface_address: commands.append(("vsys", *path, "interface-address", "interface", item.to_interface))
        if item.translated_addresses:
            commands.append(("vsys", *path, "translated-address", "[", *item.translated_addresses, "]"))
    if item.destination_translated_address:
        commands.append(("vsys", *base, "destination-translation", "translated-address", item.destination_translated_address))
    if item.destination_translated_port:
        commands.append(("vsys", *base, "destination-translation", "translated-port", item.destination_translated_port))
    return commands
