from __future__ import annotations

from functools import lru_cache
from typing import Any

from ..presentation import safe_value, source_value


@lru_cache(maxsize=64)
def _split_fields(allowed: str) -> tuple[str, ...]:
    return tuple(allowed.split())


def _source_record(item: Any, allowed: str) -> dict[str, Any]:
    return {
        field: safe_value(source_value(item, field)) for field in _split_fields(allowed)
    }


def _name(value: Any) -> Any:
    return getattr(value, "name", value)


from ..presentation import has_source_evidence, management_records
from ..presentation_schema import SOURCE_SECTIONS


def build_source_sections(config, defer_details):
    source = {}
    for section, spec in SOURCE_SECTIONS.items():
        if defer_details and section == "Addresses":
            source["addresses"] = []
            continue
        records = getattr(config, spec[0], ()) or ()
        singleton = bool(getattr(type(records), "model_fields", None))
        if singleton:
            records = (records,)
        if section in {"DNS Settings", "System Settings", "HTTP Server"}:
            records = management_records(config, spec[0])
        if section == "Device Settings":
            records = (item for item in records if item.name.startswith("source-setting:"))
        if len(spec) == 3:
            records = (
                child
                for parent in records
                for child in (getattr(parent, spec[1], ()) or ())
            )
            fields = spec[2]
        else:
            fields = spec[1]
        if section == "Policy Routing":
            records = (
                item
                for item in records
                if any(
                    getattr(item, key, None)
                    for key in (
                        "policy_route_maps",
                        "policy_route_cost",
                        "policy_route_path_monitors",
                    )
                )
            )
        source[section.lower().replace(" ", "_")] = [
            _source_record(item, fields) for item in records
        ]
    source["management_settings"] = {
        "dns": safe_value(config.dns_settings)
        if has_source_evidence(config.dns_settings)
        else None,
        "system": safe_value(config.system_settings)
        if has_source_evidence(config.system_settings)
        else None,
        "http_server": safe_value(config.http_server)
        if has_source_evidence(config.http_server)
        else None,
        "connection_controls": safe_value(config.connection_controls),
        "management_settings": safe_value(config.management_settings),
    }
    source["failover_config"] = (
        safe_value(config.failover_config)
        if has_source_evidence(config.failover_config)
        else None
    )
    source["multi_context_system"] = (
        safe_value(config.multi_context_system)
        if has_source_evidence(config.multi_context_system)
        else None
    )
    source = {
        "interfaces": source.pop("interfaces"),
        "zones": source.pop("zones"),
        "addresses": source.pop("addresses"),
        "address_groups": source.pop("address_groups"),
        "services": source.pop("services"),
        "service_groups": source.pop("service_groups"),
        "schedules": source.pop("time_ranges"),
        "acl_rules": source.pop("acl_rules"),
        "nat_rules": source.pop("nat_rules"),
        "mpf": {
            key: source.pop(key)
            for key in ("class_maps", "policy_maps", "service_policies", "inspection_regex")
        },
        "dhcp": {
            key: source.pop(key)
            for key in (
                "dhcp_global_settings",
                "dhcp_servers",
                "dhcp_reservations",
                "dhcp_relays",
            )
        },
        "routing": {
            key: source.pop(key, [])
            for key in (
                "routes",
                "route_maps",
                "policy_routing",
                "sla_monitors",
                "tracks",
                "bgp",
            )
        },
        "identity": {
            key: source.pop(key)
            for key in (
                "local_users",
                "user_groups",
                "aaa_server_groups",
                "aaa_server_hosts",
                "aaa_authentication",
                "aaa_authorization",
                "aaa_accounting",
                "command_privileges",
            )
        },
        "vpn": {
            key: source.pop(key)
            for key in (
                "ike_policies",
                "ikev2_proposals",
                "crypto_settings",
                "wccp",
                "dynamic_access_policies",
                "ipsec_transform_sets",
                "ipsec_profiles",
                "crypto_maps",
                "tunnel_groups",
                "group_policies",
                "vpn_address_pools",
                "vpn_address_assignment",
                "webvpn",
                "vpdn_groups",
                "vpdn_users",
            )
        },
        "management": {
            **source.pop("management_settings"),
            **{
                key: source.pop(key)
                for key in ("dns", "dns_settings", "ntp", "management_access", "snmp", "logging", "call_home_profiles")
            },
            "device_settings": source.pop("device_settings"),
        },
        "failover": {
            "config": source.pop("failover_config"),
            "settings": source.pop("failover"),
        },
        "contexts": source.pop("contexts"),
        "other_source": source,
    }
    source["routing"]["static_routes"] = [
        _source_record(
            item,
            "source_context interface destination mask gateway administrative_distance address_family routing_context track_id tunneled raw_options raw_line",
        )
        for item in config.static_routes
    ]
    return source
