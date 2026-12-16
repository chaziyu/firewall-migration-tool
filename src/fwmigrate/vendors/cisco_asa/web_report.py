"""Cisco ASA source preview serialization."""

from __future__ import annotations

from collections import Counter, defaultdict
from functools import lru_cache
from typing import TYPE_CHECKING, Any
from fwmigrate.analysis.maintenance.lifecycle import evaluate_cisco_asa_lifecycle
from fwmigrate.source_reporting.address_presentation import project_address
from fwmigrate.source_reporting.lifecycle import build_cisco_asa_lifecycle_card
from fwmigrate.source_reporting.object_relationships import cisco_asa_address_references
from .address_semantics import asa_object_id, classify_address
from .presentation_schema import SOURCE_SECTIONS
from .presentation import has_source_evidence, management_records, safe_value, source_value
from .vpn_inspector import build_cisco_asa_vpn_inspector

if TYPE_CHECKING:
    from .source_report import ASASourceResult


@lru_cache(maxsize=64)
def _split_fields(allowed: str) -> tuple[str, ...]:
    return tuple(allowed.split())


def _source_record(item: Any, allowed: str) -> dict[str, Any]:
    return {field: safe_value(source_value(item, field)) for field in _split_fields(allowed)}


def _name(value: Any) -> Any:
    return getattr(value, "name", value)


def _source_group_members(item: Any) -> list[Any]:
    entries = getattr(item, "member_entries", ()) or ()
    if not entries:
        return list(getattr(item, "members", ()) or ())
    return [getattr(entry, "value", None) or getattr(entry, "raw", None) for entry in entries]


def _webvpn_attribute_names(value: Any) -> tuple[str, ...]:
    if hasattr(value, "explicit_fields"):
        return tuple(sorted(value.explicit_fields))
    if isinstance(value, dict):
        sensitive = ("password", "secret", "key", "token", "credential", "psk", "private")
        return tuple(sorted(key for key in value if not any(word in key.casefold() for word in sensitive)))
    return ()


def build_asa_preview(
    result: ASASourceResult,
    *,
    defer_details: bool = False,
    detail_section: str | None = None,
    **_: Any,
) -> dict[str, Any]:
    config, derived = result.config, result.derived

    def _build_inventory_rows() -> list[dict[str, Any]]:
        return [
            {
                "domain": item.domain,
                "source_path": item.source_path,
                "source_id": item.source_id,
                "status": item.status.value,
                "requires_manual_review": item.requires_manual_review,
                "notes": safe_value(item.notes),
            }
            for item in result.inventory_items
        ]

    if detail_section == "source_inventory":
        return {"rows": _build_inventory_rows()}

    def _build_policy_rows() -> list[dict[str, Any]]:
        bindings_by_acl: dict[tuple[str | None, str | None], list[Any]] = defaultdict(list)
        for binding in derived.acl_relationships.bindings:
            bindings_by_acl[(binding.source_context, binding.acl_name)].append(binding)
        rows: list[dict[str, Any]] = []
        for rule in config.access_rules:
            matching = bindings_by_acl.get((rule.source_context, rule.acl_name))
            src_endpoint = rule.source_endpoint
            dst_endpoint = rule.destination_endpoint
            src_addrs = [src_endpoint.value] if src_endpoint and src_endpoint.value else []
            dst_addrs = [dst_endpoint.value] if dst_endpoint and dst_endpoint.value else []
            services = [value for value in (rule.service, rule.protocol_object) if value]
            inactive = source_value(rule, "inactive")
            review = list(rule.review_reasons)
            for binding in matching or (None,):
                rows.append({
                    "policy_id": rule.source_order,
                    "name": rule.acl_name,
                    "acl_name": rule.acl_name,
                    "source_order": rule.source_order,
                    "source_sequence": rule.source_sequence,
                    "acl_type": rule.acl_type,
                    "action": rule.action,
                    "protocol": rule.protocol,
                    "source_addresses": list(src_addrs),
                    "destination_addresses": list(dst_addrs),
                    "services": list(services),
                    "schedule": rule.time_range,
                    "binding": (
                        f"{binding.scope}:{binding.interface}"
                        if binding and binding.interface
                        else binding.scope
                        if binding
                        else "unbound"
                    ),
                    "direction": binding.direction if binding else None,
                    "interface": binding.interface if binding else None,
                    "scope": rule.source_context,
                    "inactive": inactive,
                    "review": list(review),
                })
        return rows

    if detail_section == "policies":
        return {"rows": _build_policy_rows()}

    def _build_address_rows() -> tuple[list[dict[str, Any]], Counter, Counter]:
        incoming_refs = cisco_asa_address_references(config, derived.references)
        addr_occurrences: dict[tuple[str | None, str], int] = {}
        rows: list[dict[str, Any]] = []
        kind_counts: Counter = Counter()
        scope_counts: Counter = Counter()
        for item in config.network_objects:
            occ_key = (item.source_context, item.name)
            occ = addr_occurrences.get(occ_key, 0)
            addr_occurrences[occ_key] = occ + 1
            semantics = classify_address(item)
            obj_id = asa_object_id("network_objects", item.source_context, item.name, occ)
            kind_counts[semantics.address_kind.value] += 1
            scope_counts[item.source_context or "global"] += 1
            rows.append({
                "name": item.name,
                "value": item.value,
                "type": item.type,
                "address_family": item.address_family,
                "review": [],
                "scope": item.source_context,
                **project_address(
                    vendor="cisco_asa",
                    identity=("cisco_asa", item.source_context, "network_objects", item.name, occ),
                    name=item.name,
                    scope_id=item.source_context,
                    source_section="network_objects",
                    source_path=None,
                    source_type=item.type,
                    configured_family=item.address_family,
                    semantics=semantics,
                ),
                "incoming_references": incoming_refs.get(obj_id, []),
            })
        return rows, kind_counts, scope_counts

    if detail_section == "addresses":
        rows, _, _ = _build_address_rows()
        return {"rows": rows}
    source = {}
    for section, spec in SOURCE_SECTIONS.items():
        if defer_details and section == "Network Objects":
            source["network_objects"] = []
            continue
        records = getattr(config, spec[0], ()) or ()
        singleton = bool(getattr(type(records), "model_fields", None))
        if singleton:
            records = (records,)
        if section in {"DNS Settings", "System Settings", "HTTP Server"}:
            records = management_records(config, spec[0])
        if len(spec) == 3:
            records = (child for parent in records for child in (getattr(parent, spec[1], ()) or ()))
            fields = spec[2]
        else:
            fields = spec[1]
        if section == "Policy Routing":
            records = (item for item in records if any(getattr(item, key, None)
                       for key in ("policy_route_maps", "policy_route_cost", "policy_route_path_monitors")))
        source[section.lower().replace(" ", "_")] = [_source_record(item, fields) for item in records]
    source["management_settings"] = {"dns": safe_value(config.dns_settings) if has_source_evidence(config.dns_settings) else None,
                                     "system": safe_value(config.system_settings) if has_source_evidence(config.system_settings) else None,
                                     "http_server": safe_value(config.http_server) if has_source_evidence(config.http_server) else None,
                                     "connection_controls": safe_value(config.connection_controls),
                                     "management_settings": safe_value(config.management_settings)}
    source["failover_config"] = safe_value(config.failover_config) if has_source_evidence(config.failover_config) else None
    source["multi_context_system"] = safe_value(config.multi_context_system) if has_source_evidence(config.multi_context_system) else None
    source = {
        "interfaces": source.pop("interfaces"), "zones": source.pop("zones"),
        "addresses": source.pop("network_objects"), "address_groups": source.pop("network_groups"),
        "services": source.pop("service_objects"), "service_groups": source.pop("service_groups"),
        "schedules": source.pop("time_ranges"), "acl_rules": source.pop("acl_rules"),
        "nat_rules": source.pop("nat_rules"),
        "mpf": {key: source.pop(key) for key in ("class_maps", "policy_maps", "service_policies")},
        "dhcp": {key: source.pop(key) for key in ("dhcp_global_settings", "dhcp_servers", "dhcp_reservations", "dhcp_relays")},
        "routing": {key: source.pop(key, []) for key in ("routes", "route_maps", "policy_routing", "sla_monitors", "tracks", "bgp")},
        "identity": {key: source.pop(key) for key in ("local_users", "user_groups", "aaa_server_groups", "aaa_server_hosts", "aaa_authentication", "aaa_authorization", "aaa_accounting", "command_privileges")},
        "vpn": {key: source.pop(key) for key in ("ike_policies", "ikev2_proposals", "crypto_settings", "wccp", "dynamic_access_policies", "ipsec_transform_sets", "ipsec_profiles", "crypto_maps", "tunnel_groups", "group_policies", "vpn_address_pools", "vpn_address_assignment", "webvpn")},
        "management": {**source.pop("management_settings"),
                        **{key: source.pop(key) for key in ("dns", "ntp", "management_access", "snmp", "logging")}},
        "failover": {"config": source.pop("failover_config"), "settings": source.pop("failover")},
        "contexts": source.pop("contexts"),
        "other_source": source,
    }
    source["routing"]["static_routes"] = [_source_record(item, "source_context interface destination mask gateway administrative_distance address_family routing_context track_id tunneled raw_options raw_line") for item in config.static_routes]
    policies = [] if defer_details else _build_policy_rows()
    interfaces_by_key = {(item.source_context, item.name): item for item in config.interfaces}
    interfaces = []
    for item in derived.interface_topology.interfaces:
        original = interfaces_by_key.get((item.source_context, item.name))
        interfaces.append({
            "name": item.name, "display_name": item.nameif or item.name, "kind": item.kind,
            "ip": ([original.ip] if original and original.ip else []) +
                  [address.address for address in (original.ipv6_addresses if original else ())],
            "zone": [_name(zone) for zone in item.zones],
            "parent": _name(item.parent), "aggregate": _name(item.aggregate),
            "physical_interfaces": [_name(value) for value in item.physical_interfaces],
            "status": original.extraction_status if original else "DERIVED",
            "review": list(item.issues), "scope": item.source_context,
        })
    nat_rows = [{
        "policy_id": item.source_order, "policy_name": item.source_rule.name or item.source_rule.raw_line,
        "translation_type": item.translation_semantics, "translated_addresses": [value for value in
            (item.source_rule.mapped_source, item.source_rule.mapped_destination, item.source_rule.pat_pool) if value],
        "egress_interfaces": [item.source_rule.destination_interface] if item.source_rule.destination_interface else [],
        "source_order": item.source_order, "effective_order": item.effective_order,
        "ordering_status": item.ordering_status, "section": item.section,
        "source_context": item.source_context, "scope": item.source_context, "review": list(item.issues),
    } for item in derived.nat.rules]
    route_rows = [{
        "route_id": getattr(item.source_route, "name", None) or index,
        "destination": item.normalized_destination or item.configured_destination,
        "configured_destination": item.configured_destination, "mask": item.configured_mask,
        "gateway": item.gateway, "device": item.interface,
        "distance": item.configured_administrative_distance,
        "effective_distance": item.effective_administrative_distance,
        "track_id": item.track_id, "address_family": item.address_family,
        "status": "EXTRACTED" if item.normalized_destination else "REVIEW",
        "review": list(item.issues), "scope": item.source_context,
    } for index, item in enumerate(derived.routes.routes, 1)]
    vpn_rows = [{
        "kind": item.topology_type, "name": _name(item.source_identity),
        "attachment": _name(item.interface) or item.tunnel_interface,
        "peer": list(item.peers),
        "crypto": {"crypto_map": item.crypto_map, "transform_sets": [_name(value) for value in item.transform_sets],
                   "ikev2_proposals": [_name(value) for value in item.ikev2_proposals], "ipsec_profile": item.ipsec_profile},
        "topology": {"sequence": item.crypto_map_sequence, "crypto_acl": _name(item.crypto_acl),
                     "selector_acl": _name(item.selector_acl), "tunnel_source": item.tunnel_source,
                     "tunnel_destination": item.tunnel_destination, "resolution_status": item.resolution_status},
        "review": list(item.issues), "scope": item.source_context,
    } for item in derived.vpn.ipsec_topologies]
    validation_rows = [{
        "severity": issue.severity, "domain": issue.category, "object_name": issue.source_object,
        "field": None, "message": issue.message, "scope": issue.source_context,
    } for issue in result.validation.issues]
    unresolved_rows = [{
        "source_kind": issue.reference_kind.value, "source_name": issue.source_object,
        "source_field": issue.reference_context, "reference": issue.reference_name,
        "status": issue.status.value, "scope": issue.source_context,
        "expected_kinds": [issue.reference_kind.value],
    } for issue in derived.relationship_issues]
    scopes = sorted({item.source_context for item in (*config.interfaces, *config.access_rules, *config.nat_rules, *config.static_routes) if item.source_context})
    if defer_details:
        address_rows = []
        address_kind_counts = Counter()
        address_scope_counts = Counter()
        for item in config.network_objects:
            semantics = classify_address(item)
            address_kind_counts[semantics.address_kind.value] += 1
            address_scope_counts[item.source_context or "global"] += 1
        source["addresses"] = []
    else:
        address_rows, address_kind_counts, address_scope_counts = _build_address_rows()

    incoming_refs = cisco_asa_address_references(config, derived.references)

    grp_occurrences: dict[tuple[str | None, str], int] = {}
    address_group_rows = []
    for item in config.network_groups:
        occ_key = (item.source_context, item.name)
        occ = grp_occurrences.get(occ_key, 0)
        grp_occurrences[occ_key] = occ + 1
        obj_id = asa_object_id("network_groups", item.source_context, item.name, occ)
        address_group_rows.append({
            "object_id": obj_id,
            "name": item.name,
            "members": _source_group_members(item),
            "address_family": item.address_family,
            "review": item.review_reasons,
            "scope": item.source_context,
            "incoming_references": incoming_refs.get(obj_id, []),
        })

    svc_occurrences: dict[tuple[str | None, str], int] = {}
    service_rows = []
    for item in config.service_objects:
        occ_key = (item.source_context, item.name)
        occ = svc_occurrences.get(occ_key, 0)
        svc_occurrences[occ_key] = occ + 1
        obj_id = asa_object_id("service_objects", item.source_context, item.name, occ)
        refs = incoming_refs.get(obj_id, [])
        for port in (item.ports or (None,)):
            service_rows.append({
                "object_id": obj_id,
                "name": item.name,
                "protocol": port.protocol if port else None,
                "port": port.destination.values if port and port.destination else [],
                "source_port": port.source.values if port and port.source else None,
                "review": item.review_reasons,
                "scope": item.source_context,
                "incoming_references": refs,
            })

    sgrp_occurrences: dict[tuple[str | None, str], int] = {}
    service_group_rows = []
    for item in config.service_groups:
        occ_key = (item.source_context, item.name)
        occ = sgrp_occurrences.get(occ_key, 0)
        sgrp_occurrences[occ_key] = occ + 1
        obj_id = asa_object_id("service_groups", item.source_context, item.name, occ)
        service_group_rows.append({
            "object_id": obj_id,
            "name": item.name,
            "members": _source_group_members(item),
            "protocol": item.protocol,
            "review": item.review_reasons,
            "scope": item.source_context,
            "incoming_references": incoming_refs.get(obj_id, []),
        })

    sections = {
        "interfaces": interfaces,
        "interface_topology": interfaces,
        "addresses": address_rows,
        "address_groups": address_group_rows,
        "services": service_rows,
        "service_groups": service_group_rows,
        "schedules": [{"name": item.name, "clauses": safe_value(item.clauses),
                       "review": item.review_reasons, "scope": item.source_context} for item in config.time_ranges],
        "policies": policies, "nat": nat_rows, "routes": route_rows,
        "vpn_inspector": build_cisco_asa_vpn_inspector(config, derived),
        "vpn_tunnels": vpn_rows, "vpn_phase2": [], "validation": validation_rows,
        "unresolved_references": unresolved_rows,
    }
    sections["ipsec_profiles"] = source["vpn"]["ipsec_profiles"]
    lifecycle_result = evaluate_cisco_asa_lifecycle(config.version)
    return {
        "vendor": "cisco_asa", "hostname": config.hostname,
        "serial_number": config.serial_number,
        "source_version": config.version,
        "summary": {"objects": {"interfaces": len(config.interfaces), "addresses": len(config.network_objects),
                    "address_groups": len(config.network_groups), "services": len(config.service_objects),
                    "service_groups": len(config.service_groups), "policies": len(config.access_rules),
                    "nat": len(nat_rows), "routes": len(route_rows)},
                    "address_inventory": {
                        "total": len(config.network_objects),
                        "loaded": len(address_rows),
                        "by_kind": dict(address_kind_counts),
                        "by_scope": dict(address_scope_counts),
                        "completeness": "deferred" if defer_details else "complete",
                    },
                    "records": len(result.inventory_items),
                    "lifecycle": build_cisco_asa_lifecycle_card(lifecycle_result),
                    "validation": {"issue_count": len(validation_rows),
                                   "severity_counts": {"error": sum(row["severity"] == "error" for row in validation_rows),
                                                       "warning": sum(row["severity"] == "warning" for row in validation_rows)}},
                    "serial_number": config.serial_number,
                    "source_version": config.version,
                    "scopes": scopes,
                    "interfaces": len(config.interfaces), "network_objects": len(config.network_objects),
                    "network_groups": len(config.network_groups), "access_rules": len(config.access_rules),
                    "nat_rules": len(config.nat_rules), "routes": len(config.static_routes), "contexts": len(config.contexts)},
        "sections": sections,
        "source": source,
        "source_sections": [safe_value(item) for item in result.source_sections],
        "inventory": [] if defer_details else _build_inventory_rows(),
        "unsupported": [{"source_path": item.source_path, "source_name": item.source_name,
                         "reason": item.reason, "raw_capture": safe_value(item.raw_capture or "")}
                        for item in result.unsupported_items],
        "validation": [issue.__dict__ for issue in result.validation.issues],
        "relationships": {
            "object_groups": derived.object_group_memberships,
            "acl": safe_value(derived.acl_relationships),
            "acl_bindings": [
                {"acl_name": item.acl_name, "scope": item.scope, "direction": item.direction,
                 "interface": item.interface, "rules": [rule.source_order for rule in item.rules],
                 "issues": [issue.reason for issue in item.issues]}
                for item in derived.acl_relationships.bindings
            ],
            "mpf": safe_value(derived.mpf_relationships),
            "routing": safe_value(derived.routing_relationships),
            "identity": safe_value(derived.identity_relationships),
            "vpn_relationships": safe_value(derived.vpn_relationships),
            "interface_topology": [
                {"name": item.name, "nameif": item.nameif, "kind": item.kind,
                 "parent": _name(item.parent), "aggregate": _name(item.aggregate),
                 "physical_interfaces": [_name(value) for value in item.physical_interfaces],
                 "issues": item.issues}
                for item in derived.interface_topology.interfaces
            ],
            "nat": [{"source_context": row.source_context, "source_rule": row.rule.name,
                     "owning_object": _name(row.owning_object), "source_interface": _name(row.source_interface),
                     "destination_interface": _name(row.destination_interface), "issues": safe_value(row.issues)}
                    for row in derived.nat_relationships.rules],
            "vpn": [{"source_context": row.source.source_context, "source": row.source.name,
                     "targets": {key: _name(value) for key, value in row.targets},
                     "source_only": row.source_only, "issues": [issue.reason for issue in row.issues]}
                    for row in derived.vpn_relationships.relationships],
        },
        "coverage": [{"path": item.path, "status": item.status.value, "notes": safe_value(item.notes),
                       "line_start": item.line_start, "line_end": item.line_end}
                      for item in result.source_sections],
        "review_required": [{"source_path": item.source_path, "source_id": item.source_id,
                             "status": item.status.value, "notes": safe_value(item.notes)}
                            for item in result.inventory_items if item.requires_manual_review],
        "derived": {
            "nat": {
                "rules": [{"source_context": row.source_context, "source_rule": row.source_rule.name,
                     "source_order": row.source_order, "effective_order": row.effective_order,
                     "ordering_status": row.ordering_status, "section": row.section,
                     "translation_semantics": row.translation_semantics, "issues": safe_value(row.issues)}
                    for row in derived.nat.rules],
                "source_nat_pools": [{"source_context": row.source_context, "source_rule": row.source_rule.name,
                    "pool_type": row.pool_type, "mapped_source": row.mapped_source,
                    "mapped_object": _name(row.mapped_object),
                    "mapped_interface": _name(row.mapped_interface), "address_family": row.address_family,
                    "source_interface": _name(row.source_interface), "destination_interface": _name(row.destination_interface),
                    "translation_semantics": row.translation_semantics, "issues": row.issues}
                    for row in derived.nat.source_nat_pools],
                "vips": [{"source_context": row.source_context, "source_rule": row.source_rule.name,
                    "source_nat_order": row.source_nat_order, "source_nat_interface": _name(row.source_nat_interface),
                    "destination_nat_interface": _name(row.destination_nat_interface), "mapped_address": row.mapped_address,
                    "real_address": row.real_address, "mapped_service": row.mapped_service,
                    "real_service": row.real_service, "protocol": row.protocol,
                    "translation_type": row.translation_type, "inactive": row.inactive, "issues": safe_value(row.issues)}
                    for row in derived.nat.vips],
            },
            "vpn": {
                "ipsec": [{"source_context": row.source_context, "type": row.topology_type,
                     "source": row.source_identity.name, "crypto_map": row.crypto_map,
                     "sequence": row.crypto_map_sequence, "crypto_acl": _name(row.crypto_acl),
                     "selector_acl": _name(row.selector_acl),
                     "peers": row.peers, "tunnel_groups": [_name(v) for v in row.tunnel_groups],
                     "interface": _name(row.interface), "transform_sets": [_name(v) for v in row.transform_sets],
                     "ikev2_proposals": [_name(v) for v in row.ikev2_proposals],
                     "tunnel_interface": row.tunnel_interface, "tunnel_source": row.tunnel_source,
                     "tunnel_destination": row.tunnel_destination, "ipsec_profile": row.ipsec_profile,
                     "resolution_status": row.resolution_status, "group_policy": _name(row.group_policy),
                     "address_pools": [_name(v) for v in row.address_pools], "trustpoint": _name(row.trustpoint),
                     "issues": safe_value(row.issues)} for row in derived.vpn.ipsec_topologies],
                "remote_access": [{
                    "source_context": row.source_context, "connection_profile": row.tunnel_group.name,
                    "connection_profile_type": row.connection_profile_type,
                    "group_policy": _name(row.group_policy), "inherited_group_policy": _name(row.inherited_group_policy),
                    "authentication_server_group": _name(row.authentication_server_group),
                    "local_authentication_available": row.local_authentication_available,
                    "address_pools": [_name(value) for value in row.address_pools],
                    "dhcp_servers": [_name(value) for value in row.dhcp_servers],
                    "address_assignment_methods": row.address_assignment_methods,
                    "vpn_protocols": row.vpn_protocols, "vpn_access_hours": _name(row.vpn_access_hours),
                    "vpn_filter_acl": _name(row.vpn_filter_acl), "split_tunnel_policy": row.split_tunnel_policy,
                    "split_tunnel_acl": _name(row.split_tunnel_acl), "dns_servers": row.dns_servers,
                    "wins_servers": row.wins_servers, "default_domain": row.default_domain,
                    "enabled_interfaces": [_name(value) for value in row.enabled_interfaces],
                    "webvpn_attributes": {layer: _webvpn_attribute_names(value)
                                          for layer, value in row.webvpn_attributes},
                    "trustpoints": [_name(value) for value in row.trustpoints],
                    "resolution_status": row.resolution_status, "issues": safe_value(row.issues),
                } for row in derived.vpn.remote_access],
            },
            "routes": [{"source_context": row.source_context, "destination": row.configured_destination,
                        "mask": row.configured_mask, "normalized_destination": row.normalized_destination,
                        "interface": row.interface, "gateway": row.gateway,
                        "configured_administrative_distance": row.configured_administrative_distance,
                        "effective_administrative_distance": row.effective_administrative_distance,
                        "track_id": row.track_id, "issues": safe_value(row.issues)} for row in derived.routes.routes],
        },
    }


__all__ = ["build_asa_preview"]
