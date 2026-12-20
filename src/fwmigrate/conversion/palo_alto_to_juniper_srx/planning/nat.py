"""Bounded, ordered IPv4 source NAT for standalone SRX."""
from dataclasses import replace
from hashlib import sha256
from ipaddress import IPv4Address, IPv4Interface, IPv4Network

from .source_scope import identity, in_scope
from ..models import SRXPlanItem


def _prefixes(names, objects):
    if names == ["any"] and not any(obj.source_name == "any" and obj.family in {"address", "address_group"} for obj in objects):
        return ("0.0.0.0/0",), ()
    if not names or "any" in names:
        raise ValueError("NAT_ADDRESS_MATCH_NOT_EXPLICIT")
    values, deps = [], []
    for name in names:
        matches = [obj for obj in objects if obj.source_name == name and obj.family in {"address", "address_group"}]
        if len(matches) != 1 or matches[0].blockers:
            raise ValueError("NAT_ADDRESS_REFERENCE_UNRESOLVED")
        item = matches[0]
        settings = dict(item.settings)
        if item.family != "address" or settings.get("address_type") != "prefix":
            raise ValueError("NAT_REQUIRES_EXPLICIT_IPV4_PREFIX_OBJECTS")
        values.append(str(IPv4Network(settings["value"])))
        deps.append(item.key)
    return tuple(dict.fromkeys(values)), tuple(dict.fromkeys(deps))


def _routed_pool(translation, objects, interfaces, confirmation):
    if confirmation != "confirmed":
        raise ValueError("NAT_POOL_RETURN_ROUTING_CONFIRMATION_REQUIRED")
    if (getattr(translation, "interface", None) or getattr(translation, "ip", None)
            or len(getattr(translation, "translated_addresses", ()) or ()) != 1):
        raise ValueError("NAT_POOL_REQUIRES_ONE_EXPLICIT_TRANSLATED_HOST")
    prefixes, deps = _prefixes(translation.translated_addresses, objects)
    if len(prefixes) != 1 or len(deps) != 1:
        raise ValueError("NAT_POOL_REQUIRES_ONE_NAMED_IPV4_HOST")
    prefix = IPv4Network(prefixes[0])
    address = prefix.network_address
    if (prefix.prefixlen != 32 or address.is_unspecified or address.is_multicast
            or address.is_loopback or address.is_link_local or int(address) == 0xffffffff):
        raise ValueError("NAT_POOL_REQUIRES_ONE_UNICAST_IPV4_HOST")
    interface_deps = []
    for matches in interfaces.values():
        if len(matches) != 1 or matches[0].blockers:
            raise ValueError("NAT_POOL_INTERFACE_OWNERSHIP_UNVERIFIED")
        row = matches[0]
        value = dict(row.settings)
        if not value.get("address"):
            if value.get("vlan_trunk"):
                continue
            raise ValueError("NAT_POOL_INTERFACE_OWNERSHIP_UNVERIFIED")
        if address in IPv4Interface(value["address"]).network:
            raise ValueError("NAT_POOL_ON_LINK_PROXY_ARP_REQUIRES_MANUAL_REVIEW")
        interface_deps.append(row.key)
    if not interface_deps:
        raise ValueError("NAT_POOL_INTERFACE_OWNERSHIP_UNVERIFIED")
    return str(prefix), tuple(dict.fromkeys((*deps, *interface_deps)))


def plan_nat(source, selected, options=None, objects=(), zones=(), interfaces=None):
    items, previous = [], {}
    interfaces = interfaces or {}
    rules = [row for row in source.nat_rules if in_scope(row, selected)]
    rules.sort(key=lambda row: row.source_order if row.source_order is not None else 10**9)
    active_rules = [rule for rule in rules if rule.disabled != "yes"]
    order_known = all(rule.source_order is not None for rule in active_rules) and len({rule.source_order for rule in active_rules}) == len(active_rules)
    allowed = {"from_zones", "to_zones", "source", "destination", "service", "disabled",
               "source_translation", "nat_type", "description", "tags", "name"}
    for order, rule in enumerate(rules):
        disabled = rule.disabled == "yes"
        key = identity(rule, "inactive_nat" if disabled else "source_nat")
        blockers, deps, settings = [], [], {}
        name = "pan-" + sha256(key.encode()).hexdigest()[:16]
        if disabled:
            items.append(SRXPlanItem(key, "inactive_nat", identity(rule, "scope"), "nat",
                rule.name or "(unnamed)", rule.source_path, name,
                blockers=("SOURCE_ITEM_EXPLICITLY_DISABLED_NOT_RENDERED",), source_order=order))
            continue
        if (options is None or options.target_context != "root" or options.routing_table != "inet.0"
                or not order_known or rule.disabled != "no" or rule.rulebase_position not in {None, "local"}
                or rule.nat_type not in {None, "ipv4"} or rule.service != "any"
                or rule.raw_extra or set(rule.explicit_fields) - allowed
                or rule.destination_translation is not None or rule.dynamic_destination_translation is not None
                or rule.to_interface or rule.active_active_device_binding):
            blockers.append("ACTIVE_OR_UNKNOWN_NAT_UNSUPPORTED")
        try:
            if not rule.from_zones or len(rule.from_zones) != 1 or not rule.to_zones or len(rule.to_zones) != 1:
                raise ValueError("NAT_REQUIRES_ONE_EXPLICIT_ZONE_PAIR")
            from_name, to_name = rule.from_zones[0], rule.to_zones[0]
            if "any" in (from_name, to_name):
                raise ValueError("NAT_REQUIRES_ONE_EXPLICIT_ZONE_PAIR")
            src_zones = [row for row in zones if row.source_name == from_name]
            dst_zones = [row for row in zones if row.source_name == to_name]
            if len(src_zones) != 1 or len(dst_zones) != 1 or src_zones[0].blockers or dst_zones[0].blockers:
                raise ValueError("NAT_ZONE_MAPPING_UNRESOLVED")
            from_zone, to_zone = src_zones[0].target_name, dst_zones[0].target_name
            if from_zone == to_zone or any(row.source_name not in (from_name, to_name) and row.target_name in (from_zone, to_zone) for row in zones):
                raise ValueError("NAT_ZONE_COLLAPSE_OR_INTRAZONE_UNSUPPORTED")
            deps.extend((src_zones[0].key, dst_zones[0].key))
            source_prefixes, source_deps = _prefixes(rule.source, objects)
            destination_prefixes, destination_deps = _prefixes(rule.destination, objects)
            deps.extend((*source_deps, *destination_deps))
            translation = rule.source_translation
            pool = None
            if translation is None:
                if "source_translation" in rule.explicit_fields:
                    raise ValueError("NAT_EXPLICIT_TRANSLATION_UNRESOLVED")
                action = "off"
            else:
                if translation.translation_type != "dynamic-ip-and-port" or translation.raw_extra:
                    raise ValueError("NAT_ONLY_INTERFACE_OR_ROUTED_HOST_PAT_SUPPORTED")
                if getattr(translation, "translated_addresses", None):
                    pool, pool_deps = _routed_pool(translation, objects, interfaces, getattr(options, "pool_return_routing", None))
                    deps.extend(pool_deps)
                    action = "pool"
                else:
                    source_zones = [row for row in source.zones if in_scope(row, selected) and row.name == to_name]
                    mapped = interfaces.get(getattr(translation, "interface", None), ())
                    if len(source_zones) != 1 or source_zones[0].members != [translation.interface] or len(mapped) != 1 or mapped[0].blockers:
                        raise ValueError("NAT_INTERFACE_MUST_BE_SOLE_EGRESS_ZONE_MEMBER")
                    mapped_address = dict(mapped[0].settings).get("address")
                    if not mapped_address or IPv4Interface(mapped_address).ip != IPv4Address(translation.ip):
                        raise ValueError("NAT_INTERFACE_TRANSLATED_IP_NOT_PROVEN")
                    deps.append(mapped[0].key)
                    action = "interface"
            context = (from_zone, to_zone)
            ruleset = "pan-" + sha256(repr(context).encode()).hexdigest()[:16]
            settings = {"rule_set": ruleset, "from_zone": from_zone, "to_zone": to_zone,
                        "source_prefixes": source_prefixes, "destination_prefixes": destination_prefixes, "action": action}
            if pool:
                settings["pool_address"] = pool
                settings["pool_name"] = "pan-pool-" + sha256(pool.encode()).hexdigest()[:16]
            if context in previous:
                deps.append(previous[context])
            previous[context] = key
        except (ValueError, TypeError, AttributeError, KeyError) as exc:
            blockers.append(str(exc) or "ACTIVE_OR_UNKNOWN_NAT_UNSUPPORTED")
        items.append(SRXPlanItem(key, "source_nat", identity(rule, "scope"), "nat",
            rule.name or "(unnamed)", rule.source_path, name, tuple(settings.items()),
            tuple(dict.fromkeys(deps)), tuple(dict.fromkeys(blockers)), order))
    # PAN-OS evaluates a unified first-match table. Never emit a subset of
    # active NAT rules when destination or other lookup semantics are unknown.
    active = [item for item in items if item.family == "source_nat"]
    blocked = any(item.blockers for item in active)
    if blocked:
        items = [replace(item, blockers=tuple(dict.fromkeys((*item.blockers, "ACTIVE_OR_UNKNOWN_NAT_BLOCKS_ORDERED_EXPORT"))))
                 if item.family == "source_nat" else item for item in items]
    return items, blocked
