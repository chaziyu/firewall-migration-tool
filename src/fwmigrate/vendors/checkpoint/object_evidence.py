"""Read-only scoped address inventory and direct reference graph for Check Point."""
from hashlib import sha256
from ipaddress import ip_address, ip_network
import json

from .relationships.references import CPResolvedReference, iter_rule_references

ADDRESS_FIELDS = ("hosts", "networks", "address_ranges", "dns_domains",
                  "wildcard_addresses", "dynamic_addresses", "updatable_objects")
GROUP_FIELDS = ("groups", "groups_with_exclusion")
OWNER_FIELDS = ("access_rules", "nat_rules", "threat_rules", "https_inspection_rules")
KINDS = dict(zip(ADDRESS_FIELDS, ("ip_host", "ip_subnet", "ip_range", "fqdn",
                                 "ip_wildcard", "dynamic", "vendor_specific"), strict=True))


def object_id(field, item, position):
    key = ("checkpoint", field, item.domain_uid or item.domain, item.uid, item.name, position)
    return "checkpoint:" + sha256(json.dumps(key, ensure_ascii=False).encode()).hexdigest()


def address_definition(field, item):
    """Exclude dual-stack or incomplete definitions from single-interval comparisons."""
    kind = KINDS[field]
    v4 = item.ipv4_address or item.ip_address or item.subnet4 or item.network or item.ipv4_address_first
    v6 = item.ipv6_address or item.subnet6 or item.ipv6_address_first
    raw = v4 or v6 or item.fqdn or getattr(item, "domain_name", None) or getattr(item, "wildcard", None)
    if v4 and v6:
        return "vendor_specific", None, f"{v4}, {v6}"
    try:
        if kind == "ip_host":
            return kind, str(ip_address(raw)), raw
        if kind == "ip_subnet":
            mask = item.mask_length4 if v4 else item.mask_length6
            prefix = raw if raw and "/" in raw else f"{raw}/{mask}" if raw and mask is not None else None
            if prefix is not None:
                return kind, str(ip_network(prefix, strict=False)), raw
        if kind == "ip_range":
            first = item.ipv4_address_first or item.ipv6_address_first
            last = item.ipv4_address_last or item.ipv6_address_last
            if not first or not last:
                return kind, None, raw
            start, end = ip_address(first), ip_address(last)
            if start.version == end.version and int(start) <= int(end):
                return kind, f"{start}-{end}", raw
    except (ValueError, TypeError):
        pass
    return kind, None, raw


def address_rows(config):
    for field in ADDRESS_FIELDS:
        for position, item in enumerate(getattr(config, field)):
            kind, normalized, raw = address_definition(field, item)
            yield {"object_id": object_id(field, item, position), "name": item.name,
                   "scope_id": item.domain_uid or item.domain, "source_section": "addresses",
                   "address_kind": kind, "normalized_value": normalized, "value": raw}


def reference_edges(config, index, traversal=None):
    registry = {}
    for field in (*ADDRESS_FIELDS, *GROUP_FIELDS, *OWNER_FIELDS):
        for position, item in enumerate(getattr(config, field)):
            section = ("addresses" if field in ADDRESS_FIELDS else
                       "address_groups" if field in GROUP_FIELDS else None)
            registry[id(item)] = (object_id(field, item, position), section)
    if traversal is not None:
        counts = {}
        for entry in traversal.entries:
            key = id(entry.source_rule)
            counts[key] = counts.get(key, 0) + 1
        for rule in config.access_rules:
            key = id(rule)
            if counts.get(key) == 1:
                registry[key] = (registry[key][0], "policies")

    def edge(owner, field, target, reference, status):
        source = registry.get(id(owner))
        if source is None:
            return None
        resolved = registry.get(id(target))
        return {"source_object_id": source[0], "source_section": source[1],
                "source_name": owner.name or owner.uid, "scope_id": owner.domain_uid or owner.domain,
                "reference_type": type(owner).__name__, "reference_field": field,
                "configured_name": reference, "resolution_status": status,
                "target_object_id": resolved[0] if resolved else None}
    for owner, field, result in iter_rule_references(config, index):
        if field not in {"source", "destination", "original_source", "original_destination",
                         "translated_source", "translated_destination"}:
            continue
        if result.status == "source_only":
            continue
        row = edge(owner, field, result.target if isinstance(result, CPResolvedReference) else None,
                   result.reference, result.status)
        if row is not None:
            yield row
    for member in index.memberships:
        if member.status == "source_only":
            continue
        row = edge(member.owner, member.source_field, member.resolved_target,
                   member.member_reference, member.status)
        if row is not None:
            yield row
