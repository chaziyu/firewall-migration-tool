from __future__ import annotations

from .identity import source_identity

from dataclasses import fields
from functools import lru_cache
from collections import defaultdict
from typing import Any

from .source_model import PANScope, pan_scope_identity
from .source_report import PaloAltoSourceResult
from fwmigrate.analysis.maintenance.lifecycle import evaluate_paloalto_lifecycle
from fwmigrate.source_reporting.lifecycle import build_paloalto_lifecycle_card
from .vpn_inspector import build_paloalto_vpn_inspector
from .relationships.address_interfaces import address_interface_associations
from .address_semantics import classify_address
from fwmigrate.source_reporting.address_presentation import address_object_id, project_address
from fwmigrate.source_reporting.object_relationships import palo_alto_address_references, palo_alto_group_references
from .relationships.topology import pan_topology_object_id
from fwmigrate.source_reporting.route_relationships import pan_route_id, pan_router_id, pan_interface_id
from fwmigrate.source_reporting.system_relationships import pan_management_id


_PREVIEW_RECORD_LIMIT = 200


_EMPTY_SCOPE_FIELDS = {
    "scope": "<unscoped>",
    "scope_type": None,
    "scope_name": None,
    "device_name": None,
    "device_serial": None,
    "device_group": None,
    "parent_device_group": None,
    "vsys": None,
    "template": None,
    "template_stack": None,
}


@lru_cache(maxsize=256)
def _dataclass_field_names(cls: type[Any]) -> tuple[str, ...]:
    return tuple(f.name for f in fields(cls))


def _scope_id(scope: PANScope | None) -> str:
    return pan_scope_identity(scope) if scope else "<unscoped>"


def _jsonable(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, dict):
        return {key: _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    if hasattr(value, "model_dump"):
        return value.model_dump()
    value_type = type(value)
    if hasattr(value_type, "__dataclass_fields__"):
        return {name: _jsonable(getattr(value, name)) for name in _dataclass_field_names(value_type)}
    return value


def build_panos_preview(
    analysis: PaloAltoSourceResult, *, defer_details: bool = False, detail_section: str | None = None,
) -> dict[str, Any]:
    if detail_section == "unresolved_references":
        # Keep legacy Diagnostics rows and the structured reference evidence
        # available through the same on-demand request.
        return {
            "rows": list(analysis.derived.unresolved_references),
            "unresolved_references": [
                _jsonable(item) for item in analysis.derived.reference_resolutions if item.status != "RESOLVED"
            ],
        }

    config = analysis.config
    records = config.source_inventory
    identity_reviews = defaultdict(list)
    reviews: dict[tuple[str, str | None, str | None], list[str]] = defaultdict(list)
    review_fallbacks: dict[tuple[str, str | None], list[str]] = defaultdict(list)
    for issue in analysis.validation.issues:
        scope_id = _scope_id(issue.source_scope)
        if issue.source_identity:
            identity_reviews[issue.source_identity].append(issue.message)
        else:
            reviews[(scope_id, issue.source_path, issue.source_name)].append(issue.message)
        if issue.source_path is None:
            review_fallbacks[(scope_id, issue.source_name)].append(issue.message)

    scope_cache: dict[int, dict[str, Any]] = {}

    def scope_fields(item: Any) -> dict[str, Any]:
        scope = item if isinstance(item, PANScope) else getattr(item, "scope", None)
        if scope is None:
            base = _EMPTY_SCOPE_FIELDS
        else:
            cache_key = id(scope)
            base = scope_cache.get(cache_key)
            if base is None:
                base = {
                    "scope": _scope_id(scope),
                    "scope_type": scope.kind,
                    "scope_name": scope.name,
                    "device_name": scope.device_name,
                    "device_serial": scope.device_serial,
                    "device_group": scope.device_group,
                    "parent_device_group": scope.parent_device_group,
                    "vsys": scope.vsys,
                    "template": scope.template_provenance.get("template"),
                    "template_stack": scope.template_stack,
                }
                scope_cache[cache_key] = base
        return {**base, "rulebase_position": getattr(item, "rulebase_position", None)}

    def build_inventory_rows():
        return [{"extraction_status": analysis.accounting.inventory_status(record),
                           "kind": record.kind, "source_path": record.source_path, "name": record.name,
                           "source_order": record.source_order, "values": record.values, **scope_fields(record)}
                          for record in records]

    if detail_section == "source_inventory":
        return {"rows": build_inventory_rows()}

    def review(item: Any, identity: tuple, scope_id: str) -> list[str]:
        name = getattr(item, "name", None)
        path = getattr(item, "source_path", None)
        return [*identity_reviews.get(identity, []),
                *(reviews.get((scope_id, path, name), []) or
                  (review_fallbacks.get((scope_id, name), []) if path is None else []))]

    def source_row(item: Any) -> dict[str, Any]:
        fields = item.model_dump(mode="json", exclude={"scope", "raw_extra", "explicit_fields", "public_key"})
        identity = source_identity(item)
        scope = scope_fields(item)
        # Child metadata uses the same report key as parent metadata; keep the API alias.
        for name in ("client_authentication", "client_configs"):
            for child in fields.get(name) or ():
                child["additional_settings"] = child["raw_extra"]
        fields["source_identity"] = list(identity)
        fields["additional_settings"] = item.raw_extra
        fields["explicit_fields"] = sorted(item.explicit_fields)
        fields["review"] = review(item, identity, scope["scope"])
        fields.update(scope)
        return fields

    def rule_rows(items):
        positions = defaultdict(int)
        for item in items:
            scope_id = _scope_id(item.scope)
            key = (scope_id, item.rulebase_position)
            positions[key] += 1
            # Keep the old API alias; the UI uses source_order and rule_uuid instead.
            row = source_row(item)
            row["policy_id"] = item.source_order
            row["rule_order"] = positions[key]
            row["rule_uuid"] = item.raw_extra.get("@attributes", {}).get("uuid")
            yield row

    def build_policy_rows() -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for row in rule_rows(config.security_rules):
            row["object_id"] = address_object_id(("palo_alto", "policy", *row["source_identity"]))
            row["source_interfaces"] = row["from_zones"]
            row["destination_interfaces"] = row["to_zones"]
            row["source_addresses"] = row["source"]
            row["destination_addresses"] = row["destination"]
            row["services"] = row["service"]
            rows.append(row)
        return rows

    def vulnerability_rows() -> list[dict[str, Any]]:
        return [
            {**source_row(item), "rules": len(item.rules or ()),
             "exceptions": len(item.exceptions or ()),
             "rule_details": [rule.model_dump(mode="json") for rule in item.rules or ()],
             "exception_details": [rule.model_dump(mode="json") for rule in item.exceptions or ()]}
            for item in config.vulnerability_profiles
        ]

    deferred_profile_sections = {
        "security_profile_groups", "vulnerability_profiles", "antivirus_profiles", "anti_spyware_profiles",
        "url_filtering_profiles", "wildfire_profiles", "file_blocking_profiles", "data_filtering_profiles",
        "dos_protection_profiles", "decryption_profiles", "certificates",
    }
    deferred_rule_sections = {"default_security_rules", "decryption_rules", "dos_rules"}
    if detail_section == "vulnerability_profiles":
        return {"rows": vulnerability_rows()}
    if detail_section in deferred_profile_sections:
        return {"rows": [source_row(item) for item in getattr(config, detail_section)]}
    if detail_section in deferred_rule_sections:
        return {"rows": list(rule_rows(getattr(config, detail_section)))}
    if detail_section == "policies":
        return {"rows": build_policy_rows()}

    address_kind_counts = defaultdict(int)
    address_scope_counts = defaultdict(int)
    if defer_details:
        addresses = []
        for item in config.addresses:
            address_kind_counts[classify_address(item).address_kind.value] += 1
            address_scope_counts[_scope_id(item.scope)] += 1
    else:
        address_interfaces = address_interface_associations(config)
        address_references = palo_alto_address_references(config, analysis.derived.reference_resolutions)
        addresses = []
        for item in config.addresses:
            identity = source_identity(item)
            semantics = classify_address(item)
            pan_identity = ("palo_alto", *identity)
            obj_id = address_object_id(pan_identity)
            scope_str = _scope_id(item.scope)
            address_kind_counts[semantics.address_kind.value] += 1
            address_scope_counts[scope_str] += 1
            row = source_row(item)
            row["object_id"] = obj_id
            row["incoming_references"] = address_references.get(obj_id, [])
            row.update(project_address(
                vendor="palo_alto",
                identity=pan_identity,
                name=item.name or "",
                scope_id=scope_str,
                source_section="address",
                source_path=item.source_path,
                source_type=semantics.effective_vendor_type,
                configured_family=None,
                semantics=semantics,
            ))
            val = item.ip_netmask or item.ip_range or item.ip_wildcard or item.fqdn
            row["name"] = item.name
            row["value"] = val
            row["type"] = next((field for field in ("ip_netmask", "ip_range", "ip_wildcard", "fqdn") if getattr(item, field)), None)
            row["address_family"] = (
                "IPv6" if ":" in (item.ip_netmask or item.ip_range or item.ip_wildcard or "")
                else "IPv4" if (item.ip_netmask or item.ip_range or item.ip_wildcard)
                else None
            )
            row["associated_interface"] = ", ".join(address_interfaces.get(identity[:4], ())) or None
            addresses.append(row)
    if detail_section == "addresses":
        return {"rows": addresses}
    group_references = palo_alto_group_references(config, analysis.derived.reference_resolutions)
    address_groups = []
    for item in config.address_groups:
        edges = group_references.get((_scope_id(item.scope), item.name or ""), [])
        dynamic = item.dynamic_filter is not None
        row = source_row(item)
        row["object_id"] = address_object_id(("palo_alto", *row["source_identity"]))
        row["members"] = item.static_members
        row["address_family"] = None
        row["exclude_members"] = []
        row["group_type"] = "dynamic" if dynamic else "static" if item.static_members is not None else "unknown"
        row["relationship_members"] = edges
        row["configured_member_count"] = len(item.static_members or ())
        row["resolved_member_count"] = sum(edge["resolution_status"] == "resolved" for edge in edges)
        row["unresolved_member_count"] = sum(edge["resolution_status"] != "resolved" for edge in edges)
        row["membership_completeness"] = "runtime_dependent" if dynamic else "source_configured"
        address_groups.append(row)
    services = []
    for item in config.services:
        protocol = item.tcp or item.udp
        row = source_row(item)
        row["object_id"] = address_object_id(("palo_alto", *row["source_identity"]))
        row["protocol"] = "tcp" if item.tcp else "udp" if item.udp else None
        row["port"] = protocol.port if protocol else None
        row["source_port"] = protocol.source_port if protocol else None
        row["generated"] = False
        services.append(row)
    service_groups = []
    for item in config.service_groups:
        row = source_row(item)
        row["generated"] = False
        row["object_id"] = address_object_id(("palo_alto", *row["source_identity"]))
        service_groups.append(row)
    policies = [] if defer_details else build_policy_rows()
    nat_rows = []
    for item, row in zip(config.nat_rules, rule_rows(config.nat_rules)):
        source_translation = item.source_translation
        translated_addresses = []
        if source_translation is not None:
            translated_addresses.extend(getattr(source_translation, "translated_addresses", None) or ())
            translated_address = getattr(source_translation, "translated_address", None)
            if translated_address:
                translated_addresses.append(translated_address)
        if item.destination_translation and item.destination_translation.translated_address:
            translated_addresses.append(item.destination_translation.translated_address)
        if item.dynamic_destination_translation:
            translated_addresses.extend(item.dynamic_destination_translation.translated_addresses or ())
        translation_type = (
            getattr(source_translation, "translation_type", None)
            or ("dynamic-destination-translation" if item.dynamic_destination_translation else None)
            or ("destination-translation" if item.destination_translation else None)
            or item.nat_type
        )
        nat_rows.append({
            "object_id": address_object_id(("palo_alto", "nat", *source_identity(item))),
            **row,
            "policy_name": item.name,
            "source_addresses": item.source,
            "destination_addresses": item.destination,
            "translation_type": translation_type,
            "nat_type": item.nat_type,
            "translated_addresses": translated_addresses,
            "source_translation_interface": getattr(source_translation, "interface", None),
            "source_translation_ip": getattr(source_translation, "ip", None),
            "egress_interfaces": [item.to_interface] if item.to_interface else item.to_zones,
        })
    interface_by_identity = {
        source_identity(item): item
        for item in [*config.interfaces, *config.interface_units]
        if item.name
    }
    topology_relationships = analysis.derived.topology_relationships
    relationships_by_id: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for edge in topology_relationships:
        edge_row = {f.name: getattr(edge, f.name) for f in fields(edge)}
        relationships_by_id[edge.source_id].append(edge_row)
        if edge.target_id:
            relationships_by_id[edge.target_id].append(edge_row)
    # Profile names are not globally unique across devices or templates.
    # Resolve only within the interface's own scope; never infer access from
    # a similarly named profile elsewhere or from a parent interface.
    management_profiles: dict[tuple[str, str], list[Any]] = defaultdict(list)
    for profile in config.management_profiles:
        if profile.name:
            management_profiles[(_scope_id(profile.scope), profile.name)].append(profile)

    def management_access_fields(item, source) -> dict[str, Any]:
        if source is None:
            return {"interface_management_access": "Unknown"}
        if not item.management_profile:
            return {"interface_management_access": "Not configured"}
        matches = management_profiles.get((item.scope, item.management_profile), ())
        if len(matches) != 1:
            return {
                "interface_management_access": "Unknown",
                "management_profile_resolution": "Ambiguous" if matches else "Unresolved",
            }
        profile = matches[0]
        preferred = ("https", "http", "ssh", "ping", "snmp", "telnet")
        enabled = {name for name, value in profile.protocols.items()
                   if str(value).strip().lower() in {"yes", "true", "1"}}
        protocols = [name.upper() for name in preferred if name in enabled]
        protocols.extend(name.upper() for name in sorted(enabled.difference(preferred)))
        return {
            "interface_management_access": ", ".join(protocols) if protocols else "None enabled",
            "management_profile_resolution": "Resolved",
            "management_access_protocols": profile.protocols,
            "management_permitted_ips": profile.permitted_ips,
        }

    interface_rows: list[dict[str, Any]] = []
    interface_depths: dict[str, int] = {}
    for item in analysis.derived.interface_topology:
        source = interface_by_identity.get(item.source_identity)
        row = {**(source_row(source) if source else {"scope": item.scope}),
               "name": item.interface, "display_name": item.interface, "kind": item.kind,
               "object_family": item.object_family,
               "ip": item.ipv4_addresses, "zone": item.zones, "parent": item.parent,
               **management_access_fields(item, source),
               "virtual_routers": item.virtual_routers, "imported_vsys": item.imported_vsys,
               "aggregate": item.aggregate, "declared_aggregate": item.declared_aggregate,
               "aggregate_members": item.aggregate_members,
               "physical_interfaces": item.physical_interfaces,
               "status": "SOURCE_ONLY" if item.object_family == "interface-placeholder" else "EXTRACTED",
               "topology_id": item.topology_id, "topology_parent_id": item.topology_parent_id,
               "topology_child_count": item.topology_child_count, "topology_depth": item.topology_depth,
               "topology_relation_type": item.parent_relation,
               "topology_issues": item.issues, "review": item.issues,
               "topology_relationships": relationships_by_id.get(item.topology_id, [])}
        if source is not None:
            row["object_id"] = pan_interface_id(source)
        interface_rows.append(row)
        interface_depths[item.topology_id] = item.topology_depth
    topology_by_key = {
        (item.scope, item.interface): item
        for item in analysis.derived.interface_topology
    }
    vpn_tunnels = []
    topology_rows_by_id = {row["topology_id"]: row for row in interface_rows}
    for item in config.ipsec_tunnels:
        topology = topology_by_key.get((_scope_id(item.scope), item.tunnel_interface))
        tunnel_id = pan_topology_object_id("ipsec-tunnel", item)
        binding = next((edge for edge in topology_relationships
                        if edge.source_id == tunnel_id and edge.relation_type == "ipsec-tunnel-interface"), None)
        parent_id = binding.target_id if binding and binding.status == "RESOLVED" else None
        issues = tuple(edge.reason or edge.status.lower() for edge in topology_relationships
                       if edge.source_id == tunnel_id and edge.status != "RESOLVED")
        vpn_row = {
            **source_row(item), "name": item.name, "display_name": item.name,
            "kind": "vpn", "object_family": "ipsec-tunnel", "interface": item.tunnel_interface,
            "ike_gateways": item.ike_gateways, "ipsec_crypto_profile": item.ipsec_crypto_profile,
            "key_type": item.key_type, "manual_key_interface": item.manual_key_interface,
            "manual_key_local_ip": item.manual_key_local_ip,
            "manual_key_local_floating_ip": item.manual_key_local_floating_ip,
            "topology_id": tunnel_id, "topology_parent_id": parent_id,
            "topology_child_count": 0,
            "topology_depth": interface_depths.get(parent_id, -1) + 1 if parent_id else 0,
            "topology_relation_type": binding.relation_type if binding and parent_id else None,
            "topology_issues": issues,
            "topology_relationships": relationships_by_id.get(tunnel_id, []),
            "parent": topology.interface if topology and parent_id else None,
            "physical_interfaces": (), "topology_path": topology.path if topology else (),
        }
        interface_rows.append(vpn_row)
        if parent_id in topology_rows_by_id:
            topology_rows_by_id[parent_id]["topology_child_count"] += 1
        vpn_tunnels.append({
            **source_row(item),
            "name": item.name,
            "interface": item.tunnel_interface,
            "ike_gateways": item.ike_gateways,
            "ipsec_crypto_profile": item.ipsec_crypto_profile,
            "key_type": item.key_type, "manual_key_interface": item.manual_key_interface,
            "manual_key_local_ip": item.manual_key_local_ip,
            "manual_key_local_floating_ip": item.manual_key_local_floating_ip,
            "topology_path": topology.path if topology else (),
            "topology_id": tunnel_id,
            "topology_relationships": relationships_by_id.get(tunnel_id, []),
        })
    for gateway in config.globalprotect_gateways:
        gateway_id = pan_topology_object_id("globalprotect-gateway", gateway)
        gateway_edges = [edge for edge in topology_relationships if edge.source_id == gateway_id]
        tunnel_edge = next((edge for edge in gateway_edges if edge.relation_type == "globalprotect-tunnel-interface"), None)
        if not gateway_edges and str(gateway.tunnel_mode or "").strip().lower() not in {"yes", "true", "1"}:
            continue
        parent_id = tunnel_edge.target_id if tunnel_edge and tunnel_edge.status == "RESOLVED" else None
        parent = topology_rows_by_id.get(parent_id)
        issues = tuple(edge.reason or edge.status.lower() for edge in gateway_edges if edge.status != "RESOLVED")
        gp_row = {
            **source_row(gateway), "name": gateway.name, "display_name": gateway.name,
            "kind": "vpn", "object_family": "globalprotect-gateway", "interface": tunnel_edge.target_name if tunnel_edge else None,
            "topology_id": gateway_id, "topology_parent_id": parent_id,
            "topology_child_count": 0,
            "topology_depth": interface_depths.get(parent_id, -1) + 1 if parent_id else 0,
            "topology_relation_type": tunnel_edge.relation_type if tunnel_edge and parent_id else None,
            "topology_issues": issues, "topology_relationships": relationships_by_id.get(gateway_id, []),
            "parent": parent.get("name") if parent else None,
            "physical_interfaces": (), "topology_path": parent.get("topology_path", ()) if parent else (),
        }
        interface_rows.append(gp_row)
        if parent_id in topology_rows_by_id:
            topology_rows_by_id[parent_id]["topology_child_count"] += 1
    routes = []
    for ri, router in enumerate(config.virtual_routers):
        for si, item in enumerate(router.static_routes or ()):
            routes.append({**source_row(item), "object_id": pan_route_id(router, item, ri, si), "route_id": item.name, "destination": item.destination, "gateway": item.nexthop_ip_address or item.nexthop,
                           "device": item.interface, "distance": item.admin_distance, "status": "EXTRACTED",
                           **scope_fields(router), "router_type": "virtual-router",
                           "router": router.name, "vrf": None})
    for ri, router in enumerate(config.logical_routers):
        for vi, vrf in enumerate(router.vrfs or ()):
            for si, item in enumerate(vrf.static_routes or ()):
                routes.append({**source_row(item), "object_id": pan_route_id(router, item, ri, si, vi), "route_id": item.name, "destination": item.destination, "gateway": item.nexthop_ip_address or item.nexthop,
                               "device": item.interface, "distance": item.admin_distance, "status": "EXTRACTED",
                               **scope_fields(router), "router_type": "logical-router",
                               "router": router.name, "vrf": vrf.name})
    validation_rows = [{"severity": item.severity, "domain": item.domain, "object_name": item.source_name,
                        "object_type": item.object_type, "source_path": item.source_path,
                        "source_identity": list(item.source_identity),
                        "field": item.field, "message": item.message, **scope_fields(item.source_scope)}
                       for item in analysis.validation.issues]
    relationship_section_families = {
        "zones": "zone", "virtual_routers": "virtual-router", "logical_routers": "logical-router",
        "interface_imports": "interface-import", "ike_gateways": "ike-gateway",
        "ipsec_tunnels": "ipsec-tunnel", "globalprotect_portals": "globalprotect-portal",
        "globalprotect_gateways": "globalprotect-gateway",
        "globalprotect_tunnel_bindings": "globalprotect-gateway-tunnel-binding",
        "sdwan_interface_profiles": "sdwan-interface-profile", "vlans": "vlan",
        "virtual_wires": "virtual-wire", "gre_tunnels": "gre-tunnel", "ha_configs": "ha-config",
    }

    def source_rows_with_relationships(section_name: str) -> list[dict[str, Any]]:
        family = relationship_section_families.get(section_name)
        result = []
        for i, item in enumerate(getattr(config, section_name)):
            row = source_row(item)
            if section_name == "management_profiles":
                row["object_id"] = pan_management_id(item)
            if section_name in ("virtual_routers", "logical_routers"):
                row["object_id"] = pan_router_id(item, section_name, i)
            if section_name in ("zones", "schedules", "application_groups"):
                row["object_id"] = address_object_id(("palo_alto", *row["source_identity"]))
            if family:
                object_id = pan_topology_object_id(family, item)
                edges = relationships_by_id.get(object_id, ())
                if edges:
                    row.update({"topology_id": object_id, "topology_relationships": edges,
                                "topology_issues": tuple(edge.get("reason") or str(edge.get("status", "")).lower() for edge in edges
                                                          if edge.get("status") not in {"RESOLVED", "SOURCE_ONLY"})})
            result.append(row)
        return result
    object_counts = {"interfaces": len(config.interfaces) + len(config.interface_units),
                     "topology_nodes": len(interface_rows),
                     "interface_placeholders": sum(row.get("object_family") == "interface-placeholder" for row in interface_rows),
                     "vpn_topology_nodes": sum(row.get("object_family") in {"ipsec-tunnel", "globalprotect-gateway"} for row in interface_rows),
                     "topology_relationships": len(topology_relationships),
                     "addresses": len(config.addresses), "address_groups": len(address_groups),
                     "services": len(services), "service_groups": len(service_groups), "policies": len(config.security_rules),
                     "nat": len(nat_rows), "routes": len(routes), "vulnerability_profiles": len(config.vulnerability_profiles),
                     "dhcp_servers": len(config.dhcp_servers), "sdwan_rules": len(config.sdwan_rules),
                     "administrators": len(config.administrators), "ike_gateways": len(config.ike_gateways),
                     "admin_roles": len(config.admin_roles), "ike_crypto_profiles": len(config.ike_crypto_profiles),
                     "ipsec_crypto_profiles": len(config.ipsec_crypto_profiles),
                     "ipsec_tunnels": len(config.ipsec_tunnels), "globalprotect_portals": len(config.globalprotect_portals),
                     "globalprotect_gateways": len(config.globalprotect_gateways),
                     "globalprotect_tunnel_bindings": len(config.globalprotect_tunnel_bindings),
                     "local_users": len(config.local_users), "local_user_groups": len(config.local_user_groups),
                     "group_mappings": len(config.group_mappings),
                     "sdwan_interface_profiles": len(config.sdwan_interface_profiles),
                     "sdwan_path_quality_profiles": len(config.sdwan_path_quality_profiles),
                     "sdwan_traffic_distribution_profiles": len(config.sdwan_traffic_distribution_profiles),
                     "sdwan_saas_quality_profiles": len(config.sdwan_saas_quality_profiles),
                     "sdwan_error_correction_profiles": len(config.sdwan_error_correction_profiles),
                     "management_profiles": len(config.management_profiles),
                     "interface_imports": len(config.interface_imports),
                     "virtual_routers": len(config.virtual_routers),
                     "logical_routers": len(config.logical_routers),
                     "system_settings": len(config.system_settings),
                     "ha_configs": len(config.ha_configs),
                     "device_setup_settings": len(config.device_setup_settings),
                     "panorama_scopes": len(config.panorama_scopes),
                     "qos_rules": len(config.qos_rules),
                     "pbf_rules": len(config.pbf_rules),
                     "decryption_rules": len(config.decryption_rules),
                     "tunnel_inspect_rules": len(config.tunnel_inspect_rules),
                     "app_override_rules": len(config.app_override_rules),
                     "authentication_rules": len(config.authentication_rules),
                     "dos_rules": len(config.dos_rules),
                     "application_groups": len(config.application_groups),
                     "applications": len(config.custom_applications),
                     "regions": len(config.regions),
                     "dynamic_user_groups": len(config.dynamic_user_groups),
                     "hip_objects": len(config.hip_objects),
                     "hip_profiles": len(config.hip_profiles),
                     "external_lists": len(config.external_lists),
                     "custom_url_categories": len(config.custom_url_categories),
                     "data_patterns": len(config.data_patterns),
                     "custom_threats": len(config.custom_threats),
                     "antivirus_profiles": len(config.antivirus_profiles),
                     "anti_spyware_profiles": len(config.anti_spyware_profiles),
                     "url_filtering_profiles": len(config.url_filtering_profiles),
                     "file_blocking_profiles": len(config.file_blocking_profiles),
                     "wildfire_profiles": len(config.wildfire_profiles),
                     "data_filtering_profiles": len(config.data_filtering_profiles),
                     "dos_protection_profiles": len(config.dos_protection_profiles),
                     "decryption_profiles": len(config.decryption_profiles),
                     "log_forwarding_profiles": len(config.log_forwarding_profiles),
                     "authentication_profiles": len(config.authentication_profiles),
                     "authentication_sequences": len(config.authentication_sequences),
                     "vlans": len(config.vlans),
                     "virtual_wires": len(config.virtual_wires),
                     "gre_tunnels": len(config.gre_tunnels),
                     "dns_proxies": len(config.dns_proxies),
                     "qos_interfaces": len(config.qos_interfaces),
                     "qos_profiles": len(config.qos_profiles),
                     "zone_protection_profiles": len(config.zone_protection_profiles),
                     "monitor_profiles": len(config.monitor_profiles),
                     "lldp_profiles": len(config.lldp_profiles),
                     "bfd_profiles": len(config.bfd_profiles),
                     "gp_clientless_apps": len(config.gp_clientless_apps),
                     "gp_clientless_app_groups": len(config.gp_clientless_app_groups),
                     "gp_mdms": len(config.gp_mdms),
                     "radius_server_profiles": len(config.radius_server_profiles),
                     "ldap_server_profiles": len(config.ldap_server_profiles),
                     "tacplus_server_profiles": len(config.tacplus_server_profiles),
                     "kerberos_server_profiles": len(config.kerberos_server_profiles),
                     "saml_idp_server_profiles": len(config.saml_idp_server_profiles),
                     "mfa_server_profiles": len(config.mfa_server_profiles),
                     "certificates": len(config.certificates),
                     "ssl_tls_service_profiles": len(config.ssl_tls_service_profiles),
                     "syslog_server_profiles": len(config.syslog_server_profiles),
                     "email_server_profiles": len(config.email_server_profiles),
                     "snmptrap_server_profiles": len(config.snmptrap_server_profiles),
                     "http_server_profiles": len(config.http_server_profiles),
                     "netflow_server_profiles": len(config.netflow_server_profiles),
                     "password_complexities": len(config.password_complexities),
                     "password_profiles": len(config.password_profiles),
                     "user_id_agents": len(config.user_id_agents),
                     "device_objects": len(config.device_objects),
                     "scp_server_profiles": len(config.scp_server_profiles),
                     "ssh_server_profiles": len(config.ssh_server_profiles),
                     "user_id_settings": len(config.user_id_settings),
                     "log_setting_categories": len(config.log_setting_categories)}
    vdoms = sorted({scope.vsys for scope in config.scopes if scope.vsys})
    inventory_rows = [] if defer_details else build_inventory_rows()
    coverage = [_jsonable(item) for item in analysis.accounting.coverage]
    source_only_count = sum(status == "SOURCE_ONLY" for status in analysis.accounting.record_statuses.values())
    unsupported_count = sum(status == "UNSUPPORTED" for status in analysis.accounting.record_statuses.values())
    lifecycle_result = evaluate_paloalto_lifecycle(
        config.detail_version or config.source_version,
        is_exact_version=bool(config.detail_version),
        cache_only=True,
    )
    return {
        "vendor": "palo_alto",
        "hostname": config.hostname,
        "source_version": config.source_version,
        "detail_version": config.detail_version,
        "summary": {
            "objects": object_counts,
            "address_inventory": {
                "total": len(config.addresses),
                "loaded": len(config.addresses),
                "by_kind": dict(address_kind_counts),
                "by_scope": dict(address_scope_counts),
                "completeness": "unknown",
            },
            "lifecycle": build_paloalto_lifecycle_card(lifecycle_result),
            "vdoms": vdoms,
            "scopes": vdoms,
            "scope_identities": list(analysis.derived.scope_identities),
            "scope_count": len(config.scopes),
            "records": len(records),
            "source_only_count": source_only_count,
            "unsupported_count": source_only_count + unsupported_count,
            "partial_count": sum(status == "PARTIAL" for status in analysis.accounting.record_statuses.values()),
            "interfaces": len(config.interfaces),
            "addresses": len(config.addresses) + len(config.address_groups),
            "services": len(config.services) + len(config.service_groups),
            "schedules": len(config.schedules),
            "policies": len(config.security_rules),
            "default_security_rules": len(config.default_security_rules),
            "nat_rules": len(config.nat_rules),
            "routes": len(analysis.derived.static_routes),
            "virtual_routers": len(config.virtual_routers),
            "logical_routers": len(config.logical_routers),
            "vulnerability_profiles": len(config.vulnerability_profiles),
            "dhcp_servers": len(config.dhcp_servers),
            "sdwan_rules": len(config.sdwan_rules),
            "administrators": len(config.administrators),
            "admin_roles": len(config.admin_roles),
            "ike_gateways": len(config.ike_gateways),
            "ike_crypto_profiles": len(config.ike_crypto_profiles),
            "ipsec_crypto_profiles": len(config.ipsec_crypto_profiles),
            "ipsec_tunnels": len(config.ipsec_tunnels),
            "globalprotect_portals": len(config.globalprotect_portals),
            "globalprotect_gateways": len(config.globalprotect_gateways),
            "local_users": len(config.local_users),
            "local_user_groups": len(config.local_user_groups),
            "group_mappings": len(config.group_mappings),
            "sdwan_interface_profiles": len(config.sdwan_interface_profiles),
            "sdwan_path_quality_profiles": len(config.sdwan_path_quality_profiles),
            "sdwan_traffic_distribution_profiles": len(config.sdwan_traffic_distribution_profiles),
            "sdwan_saas_quality_profiles": len(config.sdwan_saas_quality_profiles),
            "sdwan_error_correction_profiles": len(config.sdwan_error_correction_profiles),
            "unresolved_references": len(analysis.derived.unresolved_references),
            "relationship_issues": len(analysis.derived.relationship_issues),
            "validation_errors": len(analysis.validation.errors),
            "validation_warnings": len(analysis.validation.warnings),
            "validation": {
                "issue_count": len(analysis.validation.issues),
                "severity_counts": {
                    "error": len(analysis.validation.errors),
                    "warning": len(analysis.validation.warnings),
                },
            },
        },
        "scopes": [scope.model_dump() for scope in config.scopes],
        "scope_hierarchy": {
            "parents": list(analysis.derived.scope_hierarchy.parents),
            "ancestors": list(analysis.derived.scope_hierarchy.ancestors),
        },
        "extraction_coverage": coverage,
        "records_total": len(records),
        "records_returned": 0 if defer_details else min(len(records), _PREVIEW_RECORD_LIMIT),
        "records_truncated": bool(records) if defer_details else len(records) > _PREVIEW_RECORD_LIMIT,
        "records": [] if defer_details else [
            {
                "extraction_status": analysis.accounting.inventory_status(record),
                "kind": record.kind,
                "source_path": record.source_path,
                "name": record.name,
                "scope": record.scope.model_dump() if record.scope else None,
                "source_order": record.source_order,
                "values": record.values,
            }
            for record in records[:_PREVIEW_RECORD_LIMIT]
        ],
        "unresolved_references": [] if defer_details else [_jsonable(item) for item in analysis.derived.reference_resolutions if item.status != "RESOLVED"],
        "validation": [_jsonable(issue) for issue in analysis.validation.issues],
        "sections": {
            "applications": [{**source_row(item), "object_id": address_object_id(("palo_alto", *source_identity(item)))}
                             for item in config.custom_applications],
            **{name: [] if defer_details and name in deferred_profile_sections else source_rows_with_relationships(name) for name in (
                "tags", "schedules", "zones", "security_profile_groups", "admin_roles",
                "dhcp_servers", "sdwan_rules", "administrators", "local_users", "local_user_groups",
                "group_mappings", "ike_gateways", "ike_crypto_profiles", "ipsec_crypto_profiles",
                "ipsec_tunnels", "globalprotect_portals", "globalprotect_gateways", "globalprotect_tunnel_bindings",
                "sdwan_interface_profiles", "sdwan_path_quality_profiles", "sdwan_traffic_distribution_profiles",
                "sdwan_saas_quality_profiles", "sdwan_error_correction_profiles",
                "management_profiles", "interface_imports", "virtual_routers", "logical_routers",
                "system_settings", "ha_configs", "device_setup_settings", "panorama_scopes",
                "application_groups", "custom_applications", "regions", "dynamic_user_groups",
                "hip_objects", "hip_profiles", "external_lists", "custom_url_categories",
                "data_patterns", "custom_threats",
                "antivirus_profiles", "anti_spyware_profiles", "url_filtering_profiles",
                "file_blocking_profiles", "wildfire_profiles", "data_filtering_profiles",
                "dos_protection_profiles", "decryption_profiles", "log_forwarding_profiles",
                "authentication_profiles", "authentication_sequences",
                "vlans", "virtual_wires", "gre_tunnels", "dns_proxies",
                "qos_interfaces", "qos_profiles",
                "zone_protection_profiles", "monitor_profiles", "lldp_profiles", "bfd_profiles",
                "gp_clientless_apps", "gp_clientless_app_groups", "gp_mdms",
                "radius_server_profiles", "ldap_server_profiles", "tacplus_server_profiles",
                "kerberos_server_profiles", "saml_idp_server_profiles", "mfa_server_profiles",
                "certificates", "ssl_tls_service_profiles",
                "syslog_server_profiles", "email_server_profiles", "snmptrap_server_profiles",
                "http_server_profiles", "netflow_server_profiles",
                "password_complexities", "password_profiles", "user_id_agents",
                "device_objects", "scp_server_profiles", "ssh_server_profiles",
                "user_id_settings", "log_setting_categories",
            )},
            "qos_rules": list(rule_rows(config.qos_rules)),
            "pbf_rules": list(rule_rows(config.pbf_rules)),
            "decryption_rules": [] if defer_details else list(rule_rows(config.decryption_rules)),
            "tunnel_inspect_rules": list(rule_rows(config.tunnel_inspect_rules)),
            "app_override_rules": list(rule_rows(config.app_override_rules)),
            "authentication_rules": list(rule_rows(config.authentication_rules)),
            "dos_rules": [] if defer_details else list(rule_rows(config.dos_rules)),
            "default_security_rules": [] if defer_details else list(rule_rows(config.default_security_rules)),
            "extraction_coverage": coverage,
            "source_inventory": inventory_rows,
            "interfaces": interface_rows,
            "interface_topology": interface_rows,
            "addresses": addresses,
            "address_groups": address_groups,
            "services": services,
            "service_groups": service_groups,
            "policies": policies,
            "nat": nat_rows,
            "routes": routes,
            "vpn_inspector": build_paloalto_vpn_inspector(config, analysis.derived),
            "vpn_tunnels": vpn_tunnels,
            "vpn_phase2": [{**proxy.model_dump(mode="json", exclude={"raw_extra", "explicit_fields"}),
                            "tunnel": tunnel.name, "additional_settings": proxy.raw_extra, **scope_fields(tunnel)}
                           for tunnel in config.ipsec_tunnels for proxy in tunnel.proxy_ids or ()],
            "validation": validation_rows,
            "unresolved_references": [] if defer_details else [_jsonable(item) for item in analysis.derived.unresolved_references],
            "vulnerability_profiles": [] if defer_details else vulnerability_rows(),
        },
    }
