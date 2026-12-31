"""Explicit target mappings needed by the FortiGate to PAN-OS planner."""


from fwmigrate.vendors.fortigate.model._collections import COLLECTION_DOMAINS, collection_at
from fwmigrate.vendors.fortigate.model.address_families import (
    ipv4_dhcp_servers,
    ipv4_vips,
)
from .planning.vips import vip_policy_consumers
from .planning.interfaces import aggregate_member_owners
from .planning.vpn import vpn_mapping_requirements
from .vpn_retirement import vpn_dependent_names


def build_mapping_requirements(config, derived, *, include_configuration=False, planning_scope='full'):
    """Return only mappings consumed by the currently implemented planner.

    Recommendation-only source families do not create blocking mapping
    requirements. A target decision becomes required when a planned item
    actually consumes that target field.
    """
    if planning_scope in {'services', 'objects', 'addresses'}:
        # Match the service planner's explicit, predefined and VIP-generated
        # service domains. No interface or policy mapping is consumed.
        vdoms = set()
        if planning_scope != 'addresses':
            views = getattr(derived, 'services', None)
            vdoms.update(item.vdom or 'root' for item in (
                *getattr(views, 'definitions', ()), *getattr(views, 'groups', ()),
                *config.firewall.firewall_policies, *ipv4_vips(config)))
        if planning_scope != 'services':
            vdoms.update(item.vdom or 'root' for family in ('addresses', 'address_groups')
                         for item in collection_at(config, (COLLECTION_DOMAINS[family], family)))
        return {'vdoms': [{'source_vdom': vdom, 'requires': ['vsys']} for vdom in sorted(vdoms)],
                'interfaces': [], 'zones': [], 'required_zones': [], 'required_zone_keys': [],
                'policy_interface_references': [], 'optional': [], 'topology_issues': []}
    if planning_scope != 'full':
        raise ValueError('Unsupported early conversion scope')
    if any(interface.vdom is None for interface in config.network.interfaces):
        raise ValueError("FortiGate interface VDOM ownership is unresolved; resolve source ownership before migration planning.")
    unavailable = vpn_dependent_names(config)
    required = {}
    required_vdom_fields = {}
    zones_by_identity = {}
    for zone in config.network.zones:
        zones_by_identity.setdefault((zone.vdom or "root", zone.name), zone)
    zone_names = zones_by_identity.keys()
    member_owners = aggregate_member_owners(config)

    def need_vdom(vdom, *fields):
        vdom = vdom or "root"
        values = required_vdom_fields.setdefault(vdom, [])
        required_vdom_fields[vdom] = list(dict.fromkeys([*values, *fields]))

    def need(vdom, name, kind, reason, consumer, *fields):
        if not name or (vdom or "root", name) in unavailable or (name == "any" and kind == "interface"):
            return
        if "target_interface" in fields:
            # Executable interface planning consumes explicit VSYS import and
            # virtual-router ownership for every mapped target interface.
            need_vdom(vdom, "vsys", "virtual_router")
        key = (vdom or "root", name, kind)
        item = required.setdefault(key, {
            "source_vdom": key[0], "source_name": name, "kind": kind,
            "requires": [], "reasons": [], "_affected": {},
        })
        item["requires"] = list(dict.fromkeys([*item["requires"], *fields]))
        item["reasons"] = list(dict.fromkeys([*item["reasons"], reason]))
        item["_affected"].setdefault(reason, set()).add(consumer)

    # Tunnel allocations use the existing interface decision contract. They
    # remain held from forwarding export until the VPN is completed.
    for vdom, name, egress in vpn_mapping_requirements(config, derived):
        need_vdom(vdom, "vsys", "virtual_router")
        key = (vdom, name, "interface")
        item = required.setdefault(key, {
            "source_vdom": vdom, "source_name": name, "kind": "interface",
            "requires": ["target_interface"], "reasons": [], "_affected": {},
        })
        item["reasons"].append("vpn_tunnel")
        item["_affected"].setdefault("vpn_tunnel", set()).add(("vpn", vdom, name))
        need(vdom, egress, "interface", "vpn_egress", ("vpn", vdom, name), "target_interface")

    if include_configuration:
        for interface in config.network.interfaces:
            fields = ("target_interface",) if (interface.vdom or "root", interface.name) in member_owners else ("target_interface", "target_zone")
            need(interface.vdom, interface.name, "interface", "design_configuration",
                 ("interface", interface.vdom or "root", interface.name), *fields)
        for zone in config.network.zones:
            need(zone.vdom, zone.name, "zone", "design_configuration",
                 ("zone", zone.vdom or "root", zone.name), "target_zone")
            need_vdom(zone.vdom, "vsys")

    # VSYS-scoped families that the planner currently produces directly.
    for section in ("addresses", "address_groups", "recurring_schedules", "one_time_schedules"):
        for item in collection_at(config, (COLLECTION_DOMAINS[section], section)):
            need_vdom(getattr(item, "vdom", None), "vsys")
    service_views = getattr(derived, "services", None)
    for item in (*getattr(service_views, "definitions", ()), *getattr(service_views, "groups", ())):
        need_vdom(getattr(item, "vdom", None), "vsys")

    # DHCP is now an executable planner family. Its PAN-OS server is bound to
    # the mapped target interface, so it consumes the existing interface
    # decision instead of introducing a DHCP-specific target mapping.
    for dhcp_index, server in enumerate(ipv4_dhcp_servers(config)):
        vdom = server.vdom or "root"
        if server.interface:
            identity = server.id if server.id is not None else server.interface or dhcp_index
            need(vdom, server.interface, "interface", "dhcp_server",
                 ("dhcp_server", vdom, identity), "target_interface")

    for policy_index, policy in enumerate(config.firewall.firewall_policies):
        vdom = policy.vdom or "root"
        need_vdom(vdom, "vsys")
        identity = policy.policy_id if policy.policy_id is not None else policy.name or policy_index
        consumer = ("security_policy", vdom, identity)
        for name in (*(getattr(policy, "srcintf", None) or ()), *(getattr(policy, "dstintf", None) or ())):
            kind = "zone" if (vdom, name) in zone_names else "interface"
            # Security rules consume zones. A source zone additionally produces a
            # PlannedZone, which consumes mappings for each explicit member.
            need(vdom, name, kind, "security_policy", consumer, "target_zone")
            if kind == "zone":
                zone = zones_by_identity[(vdom, name)]
                for member in zone.members or ():
                    need(vdom, member, "interface", "zone_membership",
                         ("zone_membership", vdom, name), "target_interface")

    for route_index, route in enumerate(config.routing.static_routes):
        vdom = route.vdom or "root"
        need_vdom(vdom, "virtual_router")
        if route.device:
            identity = route.seq_num if route.seq_num is not None else route_index
            need(vdom, route.device, "interface", "static_route",
                 ("static_route", vdom, identity), "target_interface")

    policies = {(item.vdom or "root", item.policy_id): item for item in config.firewall.firewall_policies}
    for nat in getattr(derived, "nat", ()):
        vdom = getattr(nat, "vdom", None) or "root"
        need_vdom(vdom, "vsys")
        if len(getattr(nat, "egress_interfaces", ())) == 1 and len(getattr(nat, "translated_addresses", ())) == 1:
            policy = policies.get((vdom, nat.policy_id))
            if policy:
                consumer = ("source_nat", vdom, nat.policy_id)
                for name in (*(policy.srcintf or ()), *nat.egress_interfaces):
                    kind = "zone" if (vdom, name) in zone_names else "interface"
                    need(vdom, name, kind, "source_nat", consumer, "target_zone")
                    if kind == "zone":
                        zone = zones_by_identity[(vdom, name)]
                        for member in zone.members or ():
                            need(vdom, member, "interface", "zone_membership",
                                 ("zone_membership", vdom, name), "target_interface")
                egress = nat.egress_interfaces[0]
                if (vdom, egress) not in zone_names:
                    need(vdom, egress, "interface", "source_nat", consumer, "target_interface")

    for nat in config.nat.central_snat_rules:
        if nat.status == "disable":
            continue
        vdom = nat.vdom or "root"
        need_vdom(vdom, "vsys", "virtual_router")
        for name in (*(nat.srcintf or ()), *(nat.dstintf or ())):
            kind = "zone" if (vdom, name) in zone_names else "interface"
            fields = ("target_zone", "target_interface") if kind == "interface" else ("target_zone",)
            need(vdom, name, kind, "central_snat", ("central_snat", vdom, nat.policy_id), *fields)

    vip_consumers = vip_policy_consumers(config, derived)
    for vip in ipv4_vips(config):
        vdom = vip.vdom or "root"
        consumers = [policy for policy, _ in vip_consumers.get((vdom, vip.name), ())]
        # Address planning represents every VIP, including an unreferenced VIP.
        need_vdom(vdom, "vsys")
        for policy in consumers:
            consumer = ("vip", vdom, vip.name)
            for name in policy.srcintf or ():
                kind = "zone" if (vdom, name) in zone_names else "interface"
                need(vdom, name, kind, "vip", consumer, "target_zone")
                if kind == "zone":
                    zone = zones_by_identity[(vdom, name)]
                    for member in zone.members or ():
                        need(vdom, member, "interface", "zone_membership",
                             ("zone_membership", vdom, name), "target_interface")
            if vip.extintf and vip.extintf != "any":
                kind = "zone" if (vdom, vip.extintf) in zone_names else "interface"
                need(vdom, vip.extintf, kind, "vip", consumer, "target_zone")
                if kind == "zone":
                    zone = zones_by_identity[(vdom, vip.extintf)]
                    for member in zone.members or ():
                        need(vdom, member, "interface", "zone_membership",
                             ("zone_membership", vdom, vip.extintf), "target_interface")

    # If a consumed interface is an explicit member of a FortiGate zone, the
    # planner must preserve that zone rather than assume it already exists on
    # PAN-OS. Rendering the zone consumes target_interface for every explicit
    # member so a partial membership list can never be emitted silently.
    zone_memberships = {}
    for zone in config.network.zones:
        vdom = zone.vdom or "root"
        for member in zone.members or ():
            zone_memberships.setdefault((vdom, member), []).append(zone)

    zone_consuming_interfaces = [
        (vdom, name)
        for (vdom, name, kind), item in tuple(required.items())
        if kind == "interface" and "target_zone" in item["requires"]
    ]
    source_interfaces = {(item.vdom or "root", item.name): item
                         for item in config.network.interfaces if item.name}
    for vdom, name in zone_consuming_interfaces:
        # A dedicated destination zone needs its interface, not just a zone name.
        source = source_interfaces.get((vdom, name))
        if (source is not None and (vdom, name) not in member_owners
                and not zone_memberships.get((vdom, name))
                and ((source.type or "").casefold() in {"", "physical", "ethernet", "vlan", "aggregate", "loopback"}
                     or source.vlanid is not None)):
            need(vdom, name, "interface", "standalone_zone_membership",
                 ("interface", vdom, name), "target_interface")
        for zone in zone_memberships.get((vdom, name), ()):
            consumer = ("zone_membership", vdom, zone.name)
            need(vdom, zone.name, "zone", "zone_membership", consumer, "target_zone")
            for member in zone.members or ():
                need(vdom, member, "interface", "zone_membership", consumer, "target_interface")

    # A child interface needs its explicit parent mapping only when the planned
    # target item itself consumes target_interface.
    expanded_parents = set()
    while True:
        children = [
            (vdom, name)
            for (vdom, name, kind), item in required.items()
            if kind == "interface"
            and "target_interface" in item["requires"]
            and (vdom, name) not in expanded_parents
        ]
        if not children:
            break
        for vdom, name in children:
            expanded_parents.add((vdom, name))
            item = source_interfaces.get((vdom, name))
            if item and item.interface:
                need(vdom, item.interface, "interface", "interface_parent",
                     ("interface_parent", vdom, name), "target_interface")
            if item and (item.type or "").casefold() == "aggregate":
                for member in item.members:
                    need(vdom, member, "interface", "aggregate_membership",
                         ("aggregate_membership", vdom, name), "target_interface")

    interfaces = []
    for _, value in sorted(required.items()):
        item = {key: val for key, val in value.items() if key != "_affected"}
        item["affected_by"] = {
            category: len(consumers) for category, consumers in sorted(value["_affected"].items())
        }
        item["affected_count"] = sum(item["affected_by"].values())
        item["reference_count"] = item["affected_count"]
        item["source_interface"] = value["source_name"]
        item["is_interface"] = value["kind"] == "interface"
        interfaces.append(item)

    zones = [{"source_vdom": vdom, "source_zone": name, "requires": ["target_zone"]}
             for (vdom, name, kind), item in sorted(required.items()) if kind == "zone"]
    required_keys = set(required)
    optional = [{"source_vdom": item.vdom or "root", "source_name": item.name, "kind": "interface"}
                for item in config.network.interfaces
                if item.name and (item.vdom or "root", item.name, "interface") not in required_keys]
    optional.extend({"source_vdom": item.vdom or "root", "source_name": item.name, "kind": "zone"}
                    for item in config.network.zones
                    if item.name and (item.vdom or "root", item.name, "zone") not in required_keys)

    return {
        "vdoms": [
            {"source_vdom": vdom, "requires": fields}
            for vdom, fields in sorted(required_vdom_fields.items())
            if fields
        ],
        "interfaces": interfaces,
        "zones": zones,
        "required_zones": [item["source_zone"] for item in zones],
        "required_zone_keys": [(item["source_vdom"], item["source_zone"]) for item in zones],
        "policy_interface_references": sorted({
            name
            for policy in config.firewall.firewall_policies
            for name in (*(policy.srcintf or ()), *(policy.dstintf or ()))
        }),
        "optional": optional,
        "topology_issues": [],
    }
