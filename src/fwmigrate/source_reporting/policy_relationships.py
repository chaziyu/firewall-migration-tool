"""Read-only, selected-record projection of scoped vendor references."""

from collections import Counter, defaultdict
from fwmigrate.vendors.fortigate.model.common.scope import source_scope

from fwmigrate.vendors.fortigate.model.address_families import (
    ipv4_ip_pools,
    ipv4_vip_groups,
    ipv4_vips,
    ipv6_ip_pools,
    ipv6_vip_groups,
    ipv6_vips,
)
from .address_presentation import address_object_id
from .object_relationships import fortigate_identity, fortigate_owner_id, pan_scope_key, source_identity_key
from .security_profiles import FG_FIELDS, PAN_FAMILIES, fortigate_profile_collection

SECTIONS = {
    "fortigate": ("policies", "central_snat", "vips", "vip_groups", "ip_pools", "sdwan", "routes", "ha_config", "interfaces", "interface_topology"),
    "palo_alto": ("policies", "nat", "routes", "interfaces", "interface_topology", "management_profiles"),
}


def supported_relationship_section(vendor, section):
    return isinstance(vendor, str) and isinstance(section, str) and section in SECTIONS.get(vendor, ())


def _names(value):
    return (value,) if isinstance(value, str) and value else tuple(value or ())


def _fg_inventory(config):
    return {
        "policies": config.firewall.firewall_policies,
        "central_snat": config.nat.central_snat_rules,
        "vips": (*ipv4_vips(config), *ipv6_vips(config)),
        "vip_groups": (*ipv4_vip_groups(config), *ipv6_vip_groups(config)),
        "ip_pools": (*ipv4_ip_pools(config), *ipv6_ip_pools(config)),
    }


def _fg_id(section, item, i):
    if section == "policies":
        return address_object_id(("fortigate", item.vdom, "firewall policy", item.policy_id, 0))
    return fortigate_owner_id(section, item, i)


def _fg_fields(section, owner):
    from fwmigrate.vendors.fortigate.relationships.references import ReferenceKind as K

    interface = (K.INTERFACE, K.ZONE, K.SDWAN_ZONE, K.IPSEC_PHASE1)
    ipv4 = (K.ADDRESS, K.ADDRESS_GROUP, K.WILDCARD_FQDN, K.EXTERNAL_ADDRESS)
    ipv6 = (K.ADDRESS6, K.ADDRESS_GROUP6)
    service = (K.SERVICE, K.SERVICE_GROUP)
    fields = []
    if section in ("policies", "central_snat"):
        fields += [("Network", "srcintf", interface), ("Network", "dstintf", interface)]
    if section == "policies":
        fields += [
            ("Addresses", "srcaddr", ipv4),
            ("Addresses & VIPs", "dstaddr", (*ipv4, K.VIP, K.VIP_GROUP)),
            ("Addresses", "srcaddr6", ipv6),
            ("Addresses & VIPs", "dstaddr6", (*ipv6, K.VIP6, K.VIP_GROUP6)),
            ("Services & schedule", "service", service),
            ("Services & schedule", "schedule", (K.SCHEDULE, K.SCHEDULE_GROUP)),
            ("NAT pools", "poolname", (K.IP_POOL,)), ("NAT pools", "poolname6", (K.IP_POOL6,)),
            ("Identity", "groups", (K.USER_GROUP, K.FSSO_GROUP)), ("Identity", "users", (K.LOCAL_USER,)),
        ]
        fields += [("Security profiles", field, (K[field.upper()],)) for field in FG_FIELDS]
    elif section == "central_snat":
        fields += [("Addresses", "orig_addr", ipv4), ("Addresses", "dst_addr", ipv4),
                   ("Addresses", "orig_addr6", ipv6), ("Addresses", "dst_addr6", ipv6),
                   ("NAT pools", "nat_ippool", (K.IP_POOL,)), ("NAT pools", "nat_ippool6", (K.IP_POOL6,))]
    elif section == "vip_groups":
        fields += [("VIP members", "members", (K.VIP6,) if owner.address_family == "ipv6" else (K.VIP,)),
                   ("Network", "interface", interface)]
    elif section == "vips":
        fields += [("Network", "extintf", interface), ("Services", "service", service)]
        kinds = ipv6 if owner.address_family == "ipv6" else ipv4
        fields += [("Addresses", "extaddr", kinds), ("Addresses", "mapped_addr", kinds)]
    elif section == "ip_pools":
        fields += [("Network", "associated_interface", interface), ("Network", "arp_intf", interface)]
    return fields


def _fg_resolve(index, owner, name, kinds):
    if owner.vdom is None:
        return "unverified", None, "VDOM not reported"
    scope = owner.vdom
    matches = [kind for kind in kinds if index.get(kind, vdom=scope, name=name) is not None]
    if len(matches) > 1 or any(
        index.has_duplicate(kind, scope=source_scope("vdom", scope), name=name)
        for kind in matches
    ):
        return "ambiguous", None, "Multiple definitions in this VDOM"
    hit = index.resolve_any(vdom=scope, name=name, kinds=kinds)
    if hit is None:
        return "unresolved", None, "No matching reference in the available VDOM"
    if hit.predefined:
        return "predefined", None, "Vendor predefined reference"
    return "resolved", hit.target, None


def _edge(source_id, category, field, name, status, target=None, reason=None, scope=None, *, incoming_to=None):
    return dict(source_id=source_id, target_id=incoming_to or (target["id"] if target else None),
                direction="incoming" if incoming_to else "outgoing",
                category=category, field=field, name=name, status=status,
                target=target, reason=reason, scope=scope)


def fortigate_relationships(config, index, section, object_id, *, service_rows=None):
    inventory = _fg_inventory(config)
    candidates = [item for i, item in enumerate(inventory[section]) if _fg_id(section, item, i) == object_id]
    if len(candidates) != 1:
        raise ValueError("Relationship owner is unavailable or ambiguous")
    owner = candidates[0]
    targets = {}
    for name, items in inventory.items():
        for i, item in enumerate(items):
            targets[id(item)] = dict(id=_fg_id(name, item, i), section=name)
    for group, items in ((False, config.objects.addresses), (True, config.objects.address_groups)):
        for item in items:
            path = ("firewall addrgrp" if group else "firewall address") + ("6" if item.address_family == "ipv6" else "")
            targets[id(item)] = dict(id=fortigate_identity(item, path), section="address_groups" if group else "addresses")
    for name, items in (("interfaces", config.network.interfaces), ("zones", config.network.zones),
                        ("schedules", (*config.objects.one_time_schedules, *config.objects.recurring_schedules)),
                        ("schedule_groups", config.objects.schedule_groups)):
        for i, item in enumerate(items):
            targets[id(item)] = dict(id=fortigate_owner_id(name, item, i), section=name)
    # Normalized services may split into several generated records. Only link a
    # unique report record (including the generated group representing a split).
    if service_rows is not None:
        service_targets = defaultdict(list)
        group_targets = defaultdict(list)
        for i, item in enumerate(service_rows[0]):
            if not item.generated:
                service_targets[item.vdom, item.source_name].append(
                    dict(id=fortigate_owner_id("services", item, i), section="services")
                )
        for i, item in enumerate(service_rows[1]):
            destination = dict(id=fortigate_owner_id("service_groups", item, i), section="service_groups")
            (service_targets if item.generated else group_targets)[item.vdom, item.name].append(destination)
        for items, lookup in ((config.objects.services, service_targets), (config.objects.service_groups, group_targets)):
            for item in items:
                matches = lookup.get((item.vdom, item.name), ())
                if len(matches) == 1:
                    targets[id(item)] = matches[0]
    for name in FG_FIELDS.values():
        for i, item in enumerate(fortigate_profile_collection(config, name)):
            targets[id(item)] = dict(id=address_object_id(("fortigate", item.vdom, name, item.name, i)), section=name)
    edges = []
    for category, field, kinds in _fg_fields(section, owner):
        for name in _names(getattr(owner, field, None)):
            status, target, reason = _fg_resolve(index, owner, name, kinds)
            edges.append(_edge(object_id, category, field, name, status, targets.get(id(target)), reason, owner.vdom))
    if section in ("vips", "vip_groups", "ip_pools"):
        policy_ids = defaultdict(int)
        for policy in config.firewall.firewall_policies:
            policy_ids[_fg_id("policies", policy, 0)] += 1
        for consumer_section in ("policies", "central_snat", "vip_groups"):
            for i, consumer in enumerate(inventory[consumer_section]):
                if consumer is owner or consumer.vdom != owner.vdom:
                    continue
                for _, field, kinds in _fg_fields(consumer_section, consumer):
                    if owner.name not in _names(getattr(consumer, field, None)):
                        continue
                    status, target, _ = _fg_resolve(index, consumer, owner.name, kinds)
                    if status == "resolved" and target is owner:
                        identity = _fg_id(consumer_section, consumer, i)
                        unique = consumer_section != "policies" or policy_ids[identity] == 1
                        edges.append(_edge(identity, "Referencing configuration", field,
                                           getattr(consumer, "name", None) or str(getattr(consumer, "policy_id", "")),
                                           "resolved", targets[id(consumer)] if unique else None,
                                           "Explicit reference to selected object", consumer.vdom, incoming_to=object_id))
    return edges


def _pan_category(field):
    if field in ("from_zones", "to_zones", "to_interface"):
        return "Network"
    if field.startswith(("source_translation.", "destination_translation.", "dynamic_destination_translation.")):
        return "Translation references"
    if field in ("source", "destination"):
        return "Addresses"
    if field == "application":
        return "Applications"
    if field in ("service", "schedule", "category"):
        return "Services & schedule"
    if field.startswith("profile_setting."):
        return "Security profiles"
    if field == "source_user":
        return "Identity"
    return "Other references"


def palo_alto_relationships(config, resolutions, section, object_id):
    family = "policy" if section == "policies" else "nat"
    items = config.firewall.security_rules if family == "policy" else config.nat.rules
    owners = [item for item in items if address_object_id(("palo_alto", family, *source_identity_key(item))) == object_id]
    if len(owners) != 1:
        raise ValueError("Relationship owner is unavailable or ambiguous")
    identity = source_identity_key(owners[0])
    targets = defaultdict(list)
    for name, objects in (
        ("addresses", config.objects.addresses), ("address_groups", config.objects.address_groups),
        ("services", config.objects.services), ("service_groups", config.objects.service_groups),
        ("zones", config.network.zones), ("schedules", config.objects.schedules),
        ("applications", config.objects.custom_applications), ("application_groups", config.objects.application_groups),
    ):
        for item in objects:
            targets[item.source_path, pan_scope_key(item.scope), item.name].append(
                dict(id=address_object_id(("palo_alto", *source_identity_key(item))), section=name)
            )
    from fwmigrate.vendors.palo_alto.model.config import get_panos_collection
    for name in PAN_FAMILIES.values():
        for i, item in enumerate(get_panos_collection(config, name)):
            scope = pan_scope_key(item.scope)
            targets[item.source_path, scope, item.name].append(
                dict(id=address_object_id(("palo_alto", scope, name, item.name, i)), section=name)
            )
    edges = []
    for ref in resolutions:
        if ref.owner_family != family or tuple(ref.owner_identity) != tuple(identity):
            continue
        scope = pan_scope_key(ref.resolved_target_scope)
        matches = targets.get((ref.target_source_path, scope, ref.reference_name), ())
        status, reason = ref.status.lower(), ref.resolution_reason
        if status in ("resolved", "source_only") and reason in ("PAN-OS special value", "PAN-OS address literal"):
            status = "predefined" if reason == "PAN-OS special value" else "literal"
        if len(matches) > 1 and status == "resolved":
            status, reason = "ambiguous", "Multiple report inventory identities"
        edges.append(_edge(object_id, _pan_category(ref.owner_field), ref.owner_field,
                           ref.reference_name, status, matches[0] if status == "resolved" and len(matches) == 1 else None,
                           reason, scope if ref.resolved_target_scope else pan_scope_key(ref.source_scope)))
    return edges

def fortigate_sdwan_consumers(config, index, object_id):
    """Scoped explicit zone/member consumers, never effective forwarding matches."""
    from fwmigrate.vendors.fortigate.relationships.references import ReferenceKind as K

    owners = [item for i, item in enumerate(config.network.sdwan_settings)
              if fortigate_owner_id("sdwan", item, i) == object_id]
    if len(owners) != 1:
        raise ValueError("SD-WAN owner is unavailable or ambiguous")
    owner = owners[0]
    if owner.vdom is None:
        return []
    zone_counts = Counter(zone.name for zone in owner.zones)
    zones = {zone.name: zone for zone in owner.zones if zone_counts[zone.name] == 1}
    policy_counts = Counter(_fg_id("policies", item, i) for i, item in enumerate(config.firewall.firewall_policies))
    kinds = (K.INTERFACE, K.ZONE, K.SDWAN_ZONE, K.IPSEC_PHASE1)
    edges = []
    for section, items, fields in (
        ("policies", config.firewall.firewall_policies, ("srcintf", "dstintf")),
        ("routes", config.routing.static_routes, ("device", "sdwan_zone")),
        ("central_snat", config.nat.central_snat_rules, ("srcintf", "dstintf")),
        ("shaping_policies", config.network.shaping_policies, ("srcintf", "dstintf")),
        ("policy_routes", config.routing.policy_routes, ("input_device", "output_device")),
    ):
        for i, item in enumerate(items):
            if item.vdom != owner.vdom:
                continue
            identity = _fg_id(section, item, i)
            for field in fields:
                for name in _names(getattr(item, field, None)):
                    if name not in zones:
                        continue
                    if field == "sdwan_zone":
                        expected = (K.SDWAN_ZONE,)
                    else:
                        expected = kinds
                    status, target, reason = _fg_resolve(index, item, name, expected)
                    # Do not label an interface/zone with the same name as SD-WAN.
                    if status == "resolved" and target is not zones[name]:
                        continue
                    if section == "policies":
                        unique = policy_counts[identity] == 1
                        label = item.name or str(item.policy_id)
                    elif section == "routes":
                        unique = True
                        label = str(item.dst or item.dstaddr or item.seq_num or "Route")
                    else:
                        unique = True
                        label = str(getattr(item, "policy_id", None) or getattr(item, "seq_num", None) or "Rule")
                    if status != "resolved" or not unique:
                        status = status if status != "resolved" else "ambiguous"
                    category = {"policies": "Policy consumers", "routes": "Route consumers",
                                "central_snat": "Central SNAT consumers", "shaping_policies": "Traffic shaping consumers",
                                "policy_routes": "Policy route consumers"}[section]
                    edge = _edge(identity, category, field, label, status,
                                 dict(id=identity, section=section) if status == "resolved" and section in {"policies", "routes", "central_snat"} else None,
                                 reason or "Explicit configured zone reference", owner.vdom, incoming_to=object_id)
                    edge["zone"] = name
                    edges.append(edge)
    # Explicit interface associations for BGP and policy routing. A matching
    # address or route prefix alone is not evidence of a member relationship.
    seq_counts = Counter(member.seq_num for member in owner.members)
    name_counts = Counter(member.interface for member in owner.members)
    member_names = {member.interface: member for member in owner.members
                    if member.interface and member.seq_num is not None
                    and seq_counts[member.seq_num] == 1 and name_counts[member.interface] == 1}
    for section, items, fields in (
        ("policy_routes", config.routing.policy_routes, ("input_device", "output_device")),
        ("routes", config.routing.static_routes, ("device",)),
    ):
        for i, item in enumerate(items):
            if item.vdom != owner.vdom:
                continue
            for field in fields:
                for name in _names(getattr(item, field, None)):
                    member = member_names.get(name)
                    if member is None:
                        continue
                    status, _, reason = _fg_resolve(index, item, name, (K.INTERFACE, K.IPSEC_PHASE1))
                    identity = _fg_id(section, item, i)
                    edge = _edge(identity, "Policy route consumers" if section == "policy_routes" else "Route consumers",
                                 field, str(item.seq_num), status,
                                 dict(id=identity, section=section) if status == "resolved" and section == "routes" else None,
                                 reason or "Explicit member interface reference", owner.vdom, incoming_to=object_id)
                    edge["member"] = member.seq_num
                    edges.append(edge)
    for i, bgp in enumerate(config.routing.bgp_settings):
        if bgp.vdom != owner.vdom:
            continue
        for j, neighbor in enumerate(bgp.neighbors):
            for field in ("interface", "update_source"):
                member = member_names.get(getattr(neighbor, field))
                if member is None:
                    continue
                status, _, reason = _fg_resolve(index, bgp, member.interface, (K.INTERFACE, K.IPSEC_PHASE1))
                edge = _edge(f"{object_id}:bgp:{i}:{j}", "BGP neighbors", field,
                             neighbor.ip, status, None, reason or "Explicit BGP interface reference",
                             owner.vdom, incoming_to=object_id)
                edge["member"] = member.seq_num
                edges.append(edge)

    return edges
