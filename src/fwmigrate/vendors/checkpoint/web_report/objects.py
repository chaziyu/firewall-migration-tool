from __future__ import annotations

from ..object_evidence import address_definition, object_id
from .shared import _project, build_domain_names, display_scope


def _normalized_evidence(item):
    key = "backup-normalized-object-evidence"
    return {"normalized_object_evidence": item.raw_extra[key]} if key in item.raw_extra else {}


def build_addresses_rows(*, config, reference_fields):
    domain_names = build_domain_names(config)
    addresses = []
    address_kinds = {
        "hosts": "ip_host",
        "networks": "ip_subnet",
        "address_ranges": "ip_range",
        "dns_domains": "fqdn",
        "wildcard_addresses": "ip_wildcard",
        "dynamic_addresses": "dynamic",
        "updatable_objects": "vendor_specific",
    }
    for field in (
        "hosts",
        "networks",
        "address_ranges",
        "dns_domains",
        "wildcard_addresses",
        "dynamic_addresses",
        "updatable_objects",
    ):
        for position, item in enumerate(getattr(config, field)):
            ipv4 = next(
                (
                    getattr(item, key, None)
                    for key in (
                        "ip_address",
                        "ipv4_address",
                        "network",
                        "subnet4",
                        "ipv4_address_first",
                    )
                    if getattr(item, key, None) is not None
                ),
                None,
            )
            ipv6 = next(
                (
                    getattr(item, key, None)
                    for key in ("ipv6_address", "subnet6", "ipv6_address_first")
                    if getattr(item, key, None) is not None
                ),
                None,
            )
            other = next(
                (
                    getattr(item, key, None)
                    for key in ("ipv4_address_first", "fqdn", "domain_name", "wildcard")
                    if getattr(item, key, None) is not None
                ),
                None,
            )
            address_family = (
                "Dual Stack"
                if ipv4 is not None and ipv6 is not None
                else "IPv6"
                if ipv6 is not None
                else "IPv4"
                if ipv4 is not None
                else None
            )
            _, normalized, _ = address_definition(field, item)
            def display_address(value, mask, end):
                if value is None:
                    return None
                if end is not None:
                    return f"{value} - {end}"
                if mask is not None and "/" not in str(value):
                    return f"{value}/{mask}"
                return str(value)
            display_values = [
                display_address(ipv4, item.mask_length4 if field == "networks" else None, item.ipv4_address_last if field == "address_ranges" else None),
                display_address(ipv6, item.mask_length6 if field == "networks" else None, item.ipv6_address_last if field == "address_ranges" else None),
            ]
            display_value = ", ".join(value for value in display_values if value) or other
            addresses.append(
                {
                    "name": item.name,
                    "value": display_value,
                    "object_id": object_id(field, item, position),
                    "normalized_value": normalized,
                    "ipv4_value": ipv4,
                    "ipv6_value": ipv6,
                    "type": field,
                    "address_kind": address_kinds[field],
                    "ipv4_mask_length": item.mask_length4,
                    "ipv4_range_end": item.ipv4_address_last,
                    "ipv6_mask_length": item.mask_length6,
                    "ipv6_range_end": item.ipv6_address_last,
                    "address_family": address_family,
                    "scope": display_scope(item.domain, item.domain_uid, domain_names),
                    "domain": item.domain,
                    "uid": item.uid,
                    "domain_uid": item.domain_uid,
                    "object_type": item.object_type,
                    "comments": item.comments,
                    "tags": item.tags,
                    "nat_settings": _project(item.nat_settings),
                    "is_sub_domain": getattr(item, "is_sub_domain", None),
                    **_normalized_evidence(item),
                    **reference_fields(item),
                    "review": [],
                }
            )
    return addresses


def build_address_groups_rows(*, config, ref_names, reference_fields):
    domain_names = build_domain_names(config)
    address_groups = [
        {
            "name": item.name,
            "members": ref_names(item.members),
            "exclude_members": [],
            "scope": display_scope(item.domain, item.domain_uid, domain_names),
            "uid": item.uid,
            "domain": item.domain,
            "object_id": object_id("groups", item, position),
            **_normalized_evidence(item),
            **reference_fields(item),
        }
        for position, item in enumerate(config.groups)
    ]
    address_groups.extend(
        {
            "name": item.name,
            "members": ref_names((item.include,)),
            "exclude_members": ref_names((item.except_,)),
            "scope": display_scope(item.domain, item.domain_uid, domain_names),
            "uid": item.uid,
            "domain": item.domain,
            **reference_fields(item),
            "object_id": object_id("groups_with_exclusion", item, position),
        }
        for position, item in enumerate(config.groups_with_exclusion)
    )
    return address_groups


def build_services_rows(*, config, reference_fields):
    domain_names = build_domain_names(config)
    services = [
        {
            "name": item.name,
            "protocol": item.protocol or item.ip_protocol,
            "port": item.port,
            "source_port": item.source_port,
            **({"port_index_evidence": item.raw_extra["backup-service-port-index-evidence"]}
               if "backup-service-port-index-evidence" in item.raw_extra else {}),
            **_normalized_evidence(item),
            "scope": display_scope(item.domain, item.domain_uid, domain_names),
            "uid": item.uid,
            "domain": item.domain,
            **reference_fields(item),
        }
        for item in config.services
    ]
    return services


def build_service_groups_rows(*, config, ref_names, reference_fields):
    domain_names = build_domain_names(config)
    service_groups = [
        {
            "name": item.name,
            "members": ref_names(item.members),
            "scope": display_scope(item.domain, item.domain_uid, domain_names),
            "uid": item.uid,
            "domain": item.domain,
            **reference_fields(item),
        }
        for item in config.service_groups
    ]
    return service_groups
