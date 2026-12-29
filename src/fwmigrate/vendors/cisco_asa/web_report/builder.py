from __future__ import annotations

from collections import Counter
from dataclasses import asdict
from typing import TYPE_CHECKING, Any

from fwmigrate.analysis.maintenance.lifecycle import evaluate_cisco_asa_lifecycle
from fwmigrate.source_reporting.lifecycle import build_cisco_asa_lifecycle_card

from ..address_semantics import classify_address
from ..presentation import safe_value
from ..vpn_inspector import build_cisco_asa_vpn_inspector
from .network import build_interface_rows, build_route_rows
from .objects import build_group_service_rows
from .policies import build_nat_rows
from .shared import build_source_sections
from .vpn import build_vpn_rows

if TYPE_CHECKING:
    from ..source_report import ASASourceResult
from functools import partial

from .network import _webvpn_attribute_names
from .objects import _build_address_rows as _section__build_address_rows
from .objects import _build_inventory_rows as _section__build_inventory_rows
from .policies import _build_policy_rows as _section__build_policy_rows
from .shared import _name


def build_asa_preview(
    result: ASASourceResult,
    *,
    defer_details: bool = False,
    detail_section: str | None = None,
    **_: Any,
) -> dict[str, Any]:
    config, derived = result.config, result.derived

    _build_inventory_rows = partial(_section__build_inventory_rows, result=result)

    if detail_section == "extraction_coverage":
        from fwmigrate.extraction.diagnostics import section_coverage_rows

        return {"rows": list(section_coverage_rows(result.source_sections, "cisco-asa"))}

    if detail_section == "source_inventory":
        from fwmigrate.extraction.diagnostics import inventory_diagnostic_rows

        return {"rows": list(inventory_diagnostic_rows(_build_inventory_rows()))}

    _build_policy_rows = partial(
        _section__build_policy_rows, config=config, derived=derived
    )

    if detail_section == "policies":
        return {"rows": _build_policy_rows()}

    _build_address_rows = partial(
        _section__build_address_rows, config=config, derived=derived
    )

    if detail_section == "addresses":
        rows, _, _ = _build_address_rows()
        return {"rows": rows}
    source = build_source_sections(config, defer_details)
    policies = [] if defer_details else _build_policy_rows()
    interfaces = build_interface_rows(config, derived)
    nat_rows = build_nat_rows(derived)
    route_rows = build_route_rows(derived)
    vpn_rows = build_vpn_rows(derived)
    validation_rows = [
        {
            "severity": issue.severity,
            "domain": issue.category,
            "object_name": issue.source_object,
            "field": None,
            "message": issue.message,
            "scope": issue.source_context,
        }
        for issue in result.validation.issues
    ]
    unresolved_rows = [
        {
            "source_kind": issue.reference_kind.value,
            "source_name": issue.source_object,
            "source_field": issue.reference_context,
            "reference": issue.reference_name,
            "status": issue.status.value,
            "scope": issue.source_context,
            "expected_kinds": [issue.reference_kind.value],
        }
        for issue in derived.relationship_issues
    ]
    scopes = sorted(
        {
            item.source_context
            for item in (
                *config.interfaces,
                *config.access_rules,
                *config.nat_rules,
                *config.static_routes,
            )
            if item.source_context
        }
    )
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

    address_group_rows, service_rows, service_group_rows = build_group_service_rows(
        config, derived
    )
    from fwmigrate.extraction.diagnostics import inventory_diagnostic_rows, section_coverage_rows

    coverage = list(section_coverage_rows(result.source_sections, "cisco-asa"))
    sections = {
        "source_inventory": [] if defer_details else list(inventory_diagnostic_rows(_build_inventory_rows())),
        "extraction_coverage": [] if defer_details else coverage,
        "interfaces": interfaces,
        "interface_topology": interfaces,
        "addresses": address_rows,
        "address_groups": address_group_rows,
        "services": service_rows,
        "service_groups": service_group_rows,
        "schedules": [
            {
                "name": item.name,
                "clauses": safe_value(item.clauses),
                "review": item.review_reasons,
                "scope": item.source_context,
            }
            for item in config.time_ranges
        ],
        "policies": policies,
        "nat": nat_rows,
        "routes": route_rows,
        "vpn_inspector": build_cisco_asa_vpn_inspector(config, derived),
        "vpn_tunnels": vpn_rows,
        "vpn_phase2": [],
        "validation": validation_rows,
        "unresolved_references": unresolved_rows,
    }
    sections["ipsec_profiles"] = source["vpn"]["ipsec_profiles"]
    sections["crypto_settings"] = source["vpn"]["crypto_settings"]
    sections["inspection_regex"] = source["mpf"]["inspection_regex"]
    sections["vpdn_groups"] = source["vpn"]["vpdn_groups"]
    sections["vpdn_users"] = source["vpn"]["vpdn_users"]
    sections["device_settings"] = source["management"]["device_settings"]
    sections["call_home_profiles"] = source["management"]["call_home_profiles"]
    lifecycle_result = evaluate_cisco_asa_lifecycle(config.version)
    return {
        "vendor": "cisco_asa",
        "hostname": config.hostname,
        "serial_number": config.serial_number,
        "source_version": config.version,
        "summary": {
            "diagnostic_coverage_count": len(coverage),
            "objects": {
                "interfaces": len(config.interfaces),
                "addresses": len(config.network_objects),
                "address_groups": len(config.network_groups),
                "services": len(config.service_objects),
                "service_groups": len(config.service_groups),
                "policies": len(config.access_rules),
                "nat": len(nat_rows),
                "routes": len(route_rows),
            },
            "address_inventory": {
                "total": len(config.network_objects),
                "loaded": len(address_rows),
                "by_kind": dict(address_kind_counts),
                "by_scope": dict(address_scope_counts),
                "completeness": "deferred" if defer_details else "complete",
            },
            "records": len(result.inventory_items),
            "lifecycle": build_cisco_asa_lifecycle_card(lifecycle_result),
            "validation": {
                "issue_count": len(validation_rows),
                "severity_counts": {
                    "error": sum(row["severity"] == "error" for row in validation_rows),
                    "warning": sum(
                        row["severity"] == "warning" for row in validation_rows
                    ),
                },
            },
            "serial_number": config.serial_number,
            "source_version": config.version,
            "scopes": scopes,
            "interfaces": len(config.interfaces),
            "network_objects": len(config.network_objects),
            "network_groups": len(config.network_groups),
            "access_rules": len(config.access_rules),
            "nat_rules": len(config.nat_rules),
            "routes": len(config.static_routes),
            "contexts": len(config.contexts),
        },
        "sections": sections,
        "source": source,
        "source_sections": [safe_value(item) for item in result.source_sections],
        "inventory": [] if defer_details else _build_inventory_rows(),
        "unsupported": [
            {
                "source_path": item.source_path,
                "source_name": item.source_name,
                "reason": item.reason,
                "raw_capture": safe_value(item.raw_capture or ""),
            }
            for item in result.unsupported_items
        ],
        "validation": [issue.__dict__ for issue in result.validation.issues],
        "relationships": {
            "object_groups": derived.object_group_memberships,
            "acl": safe_value(derived.acl_relationships),
            "acl_bindings": [
                {
                    "acl_name": item.acl_name,
                    "scope": item.scope,
                    "direction": item.direction,
                    "interface": item.interface,
                    "rules": [rule.source_order for rule in item.rules],
                    "issues": [issue.reason for issue in item.issues],
                }
                for item in derived.acl_relationships.bindings
            ],
            "mpf": safe_value(derived.mpf_relationships),
            "routing": safe_value(derived.routing_relationships),
            "identity": safe_value(derived.identity_relationships),
            "vpn_relationships": safe_value(derived.vpn_relationships),
            "interface_topology": [
                {
                    "name": item.name,
                    "nameif": item.nameif,
                    "kind": item.kind,
                    "parent": _name(item.parent),
                    "aggregate": _name(item.aggregate),
                    "physical_interfaces": [
                        _name(value) for value in item.physical_interfaces
                    ],
                    "issues": item.issues,
                }
                for item in derived.interface_topology.interfaces
            ],
            "nat": [
                {
                    "source_context": row.source_context,
                    "source_rule": row.rule.name,
                    "owning_object": _name(row.owning_object),
                    "source_interface": _name(row.source_interface),
                    "destination_interface": _name(row.destination_interface),
                    "issues": safe_value(row.issues),
                }
                for row in derived.nat_relationships.rules
            ],
            "vpn": [
                {
                    "source_context": row.source.source_context,
                    "source": row.source.name,
                    "targets": {key: _name(value) for key, value in row.targets},
                    "source_only": row.source_only,
                    "issues": [issue.reason for issue in row.issues],
                }
                for row in derived.vpn_relationships.relationships
            ],
        },
        "coverage": [
            {
                "path": item.path,
                "status": item.status.value,
                "notes": safe_value(item.notes),
                "line_start": item.line_start,
                "line_end": item.line_end,
            }
            for item in result.source_sections
        ],
        "review_required": [
            {
                "source_path": item.source_path,
                "source_id": item.source_id,
                "status": item.status.value,
                "notes": safe_value(item.notes),
            }
            for item in result.inventory_items
            if item.requires_manual_review
        ],
        "derived": {
            "nat": {
                "rules": [
                    {
                        "source_context": row.source_context,
                        "source_rule": row.source_rule.name,
                        "source_order": row.source_order,
                        "effective_order": row.effective_order,
                        "ordering_status": row.ordering_status,
                        "section": row.section,
                        "translation_semantics": row.translation_semantics,
                        "service_mapping": asdict(row.service_mapping) if row.service_mapping else None,
                        "object_service_port_action": row.object_service_port_action,
                        "issues": safe_value(row.issues),
                    }
                    for row in derived.nat.rules
                ],
                "source_nat_pools": [
                    {
                        "source_context": row.source_context,
                        "source_rule": row.source_rule.name,
                        "pool_type": row.pool_type,
                        "mapped_source": row.mapped_source,
                        "mapped_object": _name(row.mapped_object),
                        "mapped_interface": _name(row.mapped_interface),
                        "address_family": row.address_family,
                        "source_interface": _name(row.source_interface),
                        "destination_interface": _name(row.destination_interface),
                        "translation_semantics": row.translation_semantics,
                        "issues": row.issues,
                    }
                    for row in derived.nat.source_nat_pools
                ],
                "vips": [
                    {
                        "source_context": row.source_context,
                        "source_rule": row.source_rule.name,
                        "source_nat_order": row.source_nat_order,
                        "source_nat_interface": _name(row.source_nat_interface),
                        "destination_nat_interface": _name(
                            row.destination_nat_interface
                        ),
                        "mapped_address": row.mapped_address,
                        "real_address": row.real_address,
                        "mapped_service": row.mapped_service,
                        "real_service": row.real_service,
                        "protocol": row.protocol,
                        "translation_type": row.translation_type,
                        "inactive": row.inactive,
                        "issues": safe_value(row.issues),
                    }
                    for row in derived.nat.vips
                ],
            },
            "vpn": {
                "ipsec": [
                    {
                        "source_context": row.source_context,
                        "type": row.topology_type,
                        "source": row.source_identity.name,
                        "crypto_map": row.crypto_map,
                        "sequence": row.crypto_map_sequence,
                        "crypto_acl": _name(row.crypto_acl),
                        "selector_acl": _name(row.selector_acl),
                        "peers": row.peers,
                        "tunnel_groups": [_name(v) for v in row.tunnel_groups],
                        "interface": _name(row.interface),
                        "transform_sets": [_name(v) for v in row.transform_sets],
                        "ikev2_proposals": [_name(v) for v in row.ikev2_proposals],
                        "tunnel_interface": row.tunnel_interface,
                        "tunnel_source": row.tunnel_source,
                        "tunnel_destination": row.tunnel_destination,
                        "ipsec_profile": row.ipsec_profile,
                        "resolution_status": row.resolution_status,
                        "group_policy": _name(row.group_policy),
                        "address_pools": [_name(v) for v in row.address_pools],
                        "trustpoint": _name(row.trustpoint),
                        "issues": safe_value(row.issues),
                    }
                    for row in derived.vpn.ipsec_topologies
                ],
                "remote_access": [
                    {
                        "source_context": row.source_context,
                        "connection_profile": row.tunnel_group.name,
                        "connection_profile_type": row.connection_profile_type,
                        "group_policy": _name(row.group_policy),
                        "inherited_group_policy": _name(row.inherited_group_policy),
                        "authentication_server_group": _name(
                            row.authentication_server_group
                        ),
                        "local_authentication_available": row.local_authentication_available,
                        "address_pools": [_name(value) for value in row.address_pools],
                        "dhcp_servers": [_name(value) for value in row.dhcp_servers],
                        "address_assignment_methods": row.address_assignment_methods,
                        "vpn_protocols": row.vpn_protocols,
                        "vpn_access_hours": _name(row.vpn_access_hours),
                        "vpn_filter_acl": _name(row.vpn_filter_acl),
                        "split_tunnel_policy": row.split_tunnel_policy,
                        "split_tunnel_acl": _name(row.split_tunnel_acl),
                        "dns_servers": row.dns_servers,
                        "wins_servers": row.wins_servers,
                        "default_domain": row.default_domain,
                        "enabled_interfaces": [
                            _name(value) for value in row.enabled_interfaces
                        ],
                        "webvpn_attributes": {
                            layer: _webvpn_attribute_names(value)
                            for layer, value in row.webvpn_attributes
                        },
                        "trustpoints": [_name(value) for value in row.trustpoints],
                        "resolution_status": row.resolution_status,
                        "issues": safe_value(row.issues),
                    }
                    for row in derived.vpn.remote_access
                ],
            },
            "routes": [
                {
                    "source_context": row.source_context,
                    "destination": row.configured_destination,
                    "mask": row.configured_mask,
                    "normalized_destination": row.normalized_destination,
                    "interface": row.interface,
                    "gateway": row.gateway,
                    "configured_administrative_distance": row.configured_administrative_distance,
                    "effective_administrative_distance": row.effective_administrative_distance,
                    "track_id": row.track_id,
                    "issues": safe_value(row.issues),
                }
                for row in derived.routes.routes
            ],
        },
    }
