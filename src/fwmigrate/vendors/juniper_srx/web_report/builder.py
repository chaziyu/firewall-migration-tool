from __future__ import annotations

from typing import Any

from ..engineer_report import build_engineer_sections, engineer_section_counts
from ..transform.effective_state import EffectivePathStateIndex
from ..transform.host_inbound import HostInboundIndex
from ..validation import JuniperValidationIssueIndex
from ..vpn_inspector import build_juniper_vpn_inspector
from .inventory import _build_detail_rows, _deferred_rows, _detail_counts
from .objects import _address_group_row, _address_row
from .policies import _policy_rows, _translated_addresses
from .provenance import _candidate_count, _inheritance_count
from .shared import _project


def build_juniper_preview(
    result: Any, *, defer_details: bool = False, detail_section: str | None = None
) -> dict[str, Any]:
    from fwmigrate.extraction.diagnostics import command_coverage_rows, inventory_diagnostic_rows

    if detail_section == "extraction_coverage":
        return {"rows": list(command_coverage_rows(result.inventory_items))}
    if detail_section == "source_inventory":
        return {"rows": list(inventory_diagnostic_rows(_project(result.inventory_items)))}
    if detail_section is not None:
        return {"rows": _deferred_rows(result, detail_section)}
    config = result.config
    issue_index = JuniperValidationIssueIndex(result.validation.issues)
    scopes = [
        context.name
        if context.context_type == "root"
        else f"{context.context_type} {context.name}"
        for context in config.iter_contexts()
    ]
    interfaces, addresses, address_groups, services, service_groups = [], [], [], [], []
    schedules, policies, nat, routes, vpn_tunnels = [], [], [], [], []
    administrators = [
        {
            "context": "root",
            "name": item.name,
            "login_class": item.login_class,
            "settings": item.settings,
        }
        for item in config.admin_users.values()
    ]
    login_classes = [
        {"context": "root", "name": item.name, "settings": item.settings}
        for item in config.login_classes.values()
    ]
    idp_policies, idp_rules, utm_policies, utm_profiles = [], [], [], []
    state_index = EffectivePathStateIndex(result.derived.inheritance_view)
    extra_sections = build_engineer_sections(
        config, _project, defer_details=defer_details
    )
    detail_counts = _detail_counts(config) if defer_details else {}
    if not defer_details:
        services = _build_detail_rows(result, "services", state_index)
        service_groups = _build_detail_rows(result, "service_groups", state_index)
        idp_rules = _build_detail_rows(result, "idp_rules", state_index)
        utm_profiles = _build_detail_rows(result, "utm_profiles", state_index)
    host_inbound = HostInboundIndex(
        result.derived.effective_network, result.derived.inheritance_view
    )
    for context in config.iter_contexts():
        scope = (
            context.name
            if context.context_type == "root"
            else f"{context.context_type} {context.name}"
        )
        zones_by_interface: dict[str, list[Any]] = {}
        for zone in context.zones.values():
            for name in zone.interfaces:
                zones_by_interface.setdefault(name, []).append(zone)
        instances_by_interface: dict[str, list[str]] = {}
        for instance in context.routing_instances.values():
            for name in instance.interfaces:
                instances_by_interface.setdefault(name, []).append(instance.name)
        for interface in context.interfaces.values():
            unit_rows = [None, *interface.units.values()]
            for unit in unit_rows:
                name = (
                    interface.name if unit is None else f"{interface.name}.{unit.unit}"
                )
                addresses_for_unit = (
                    list(getattr(unit, "addresses", ())) if unit else []
                )
                interface_path = (
                    ("interfaces", interface.name, "unit", str(unit.unit))
                    if unit
                    else ("interfaces", interface.name)
                )
                zones = zones_by_interface.get(name, [])
                interfaces.append(
                    {
                        "name": name,
                        "display_name": name,
                        "kind": "logical" if unit else "physical",
                        "description": unit.description
                        if unit
                        else interface.description,
                        "vlanid": unit.vlan_id if unit else None,
                        "mtu": unit.mtu if unit else interface.mtu,
                        "encapsulation": unit.encapsulation
                        if unit
                        else interface.encapsulation,
                        "routing_instances": instances_by_interface.get(name, []),
                        **host_inbound.for_interface(scope, name),
                        "zone_host_inbound_services": [
                            {"zone": z.name, "services": z.host_inbound_system_services}
                            for z in zones
                        ],
                        "interface_host_inbound": _project(
                            [
                                {
                                    "zone": z.name,
                                    "settings": z.interface_host_inbound.get(name, {}),
                                }
                                for z in zones
                            ]
                        ),
                        "filters": _project(unit.filters) if unit else [],
                        "vrrp": _project(unit.vrrp) if unit else [],
                        "redundancy_group": interface.redundancy_group,
                        "ip": [item.address for item in addresses_for_unit],
                        "zone": [zone.name for zone in zones],
                        "parent": interface.name
                        if unit
                        else interface.redundant_parent,
                        "aggregate": interface.aggregate_parent,
                        "physical_interfaces": [],
                        "status": (
                            "INACTIVE"
                            if getattr(unit, "disabled", None) is True
                            else "ACTIVE"
                            if getattr(unit, "disabled", None) is False
                            else "INACTIVE"
                            if unit is None and interface.disabled is True
                            else "ACTIVE"
                            if unit is None and interface.disabled is False
                            else None
                        ),
                        "scope": scope,
                        "effective_state": state_index.state(scope, interface_path),
                        "provenance": _project(
                            getattr(unit, "field_provenance", None)
                            or interface.field_provenance
                        ),
                    }
                )
        if not defer_details:
            for book in context.address_books.values():
                for item in book.addresses.values():
                    addresses.append(_address_row(item, scope, book.name, state_index))
                for item in book.address_sets.values():
                    address_groups.append(
                        _address_group_row(item, scope, book.name, state_index)
                    )
        schedules.extend(
            {
                "name": item.name,
                "start_date": item.start_date,
                "stop_date": item.stop_date,
                "daily": item.daily,
                "weekdays": item.weekdays,
                "exclusions": item.exclusions,
                "scope": scope,
                "effective_state": state_index.state(
                    scope, ("schedulers", "scheduler", item.name)
                ),
                "provenance": _project(getattr(item, "provenance", None)),
            }
            for item in context.schedulers.values()
        )
        if not defer_details:
            policies.extend(_policy_rows(context, scope, state_index))
        for item in context.idp_policies.values():
            idp_policies.append(
                {
                    "context": scope,
                    "name": item.name,
                    "rulebases": list(item.rulebase),
                    "source_attributes": item.source_attributes,
                }
            )
        utm_policies.extend(
            {"context": scope, "name": item.name, "settings": item.settings}
            for item in context.utm_policies.values()
        )
        for sets in (
            context.nat.source_rule_sets,
            context.nat.destination_rule_sets,
            context.nat.static_rule_sets,
        ):
            for rule_set in sets.values():
                for order, item in enumerate(rule_set.rules, 1):
                    nat_path = (
                        "security",
                        "nat",
                        item.nat_type,
                        "rule-set",
                        rule_set.name,
                        "rule",
                        item.name,
                    )
                    nat.append(
                        {
                            "policy_name": item.name,
                            "translation_type": item.nat_type,
                            "translated_addresses": _translated_addresses(item.action),
                            "translation": _project(item.action),
                            "rule_order": order,
                            "translation_method": item.action.get("type"),
                            "pool_name": item.action.get("pool_name"),
                            "source_address_names": item.match.source_address_names,
                            "destination_address_names": item.match.destination_address_names,
                            "source_ports": item.match.source_ports,
                            "destination_ports": item.match.destination_ports,
                            "protocols": item.match.protocols,
                            "applications": item.match.applications,
                            "unknown_match_conditions": item.match.unknown_match_conditions,
                            "description": item.description,
                            "disabled": item.disabled,
                            "source_addresses": item.match.source_addresses,
                            "destination_addresses": item.match.destination_addresses,
                            "from_interfaces": list(rule_set.from_context.interfaces),
                            "from_zones": list(rule_set.from_context.zones),
                            "from_routing_instances": list(
                                rule_set.from_context.routing_instances
                            ),
                            "to_interfaces": list(rule_set.to_context.interfaces)
                            if rule_set.to_context
                            else [],
                            "to_zones": list(rule_set.to_context.zones)
                            if rule_set.to_context
                            else [],
                            "to_routing_instances": list(
                                rule_set.to_context.routing_instances
                            )
                            if rule_set.to_context
                            else [],
                            "scope": scope,
                            "rule_set": rule_set.name,
                            "effective_state": state_index.state(scope, nat_path),
                            "provenance": _project(getattr(item, "provenance", None)),
                        }
                    )
        for item in context.routes:
            for hop in item.next_hops or (None,):
                route_path = (
                    (
                        "routing-instances",
                        item.routing_instance,
                        "routing-options",
                        "static",
                        "route",
                        item.destination,
                    )
                    if item.routing_instance
                    else (
                        "routing-options",
                        "rib",
                        item.rib,
                        "static",
                        "route",
                        item.destination,
                    )
                    if item.rib
                    else ("routing-options", "static", "route", item.destination)
                )
                routes.append(
                    {
                        "route_id": item.destination,
                        "destination": item.destination,
                        "gateway": hop.value if hop else item.next_table,
                        "device": None,
                        "distance": item.preference,
                        "next_hop": hop.value if hop else None,
                        "next_table": item.next_table,
                        "qualified": hop.qualified if hop else None,
                        "preference": item.preference,
                        "next_hop_preference": hop.preference if hop else None,
                        "metric": item.metric,
                        "next_hop_metric": hop.metric if hop else None,
                        "route_action": item.action,
                        "rib": item.rib,
                        "tag": item.tag,
                        "status": "INACTIVE"
                        if item.disabled is True
                        else "ACTIVE"
                        if item.disabled is False
                        else None,
                        "routing_instance": item.routing_instance,
                        "scope": scope,
                        "effective_state": state_index.state(scope, route_path),
                        "provenance": _project(getattr(item, "provenance", None)),
                    }
                )
        for item in context.vpn.ipsec_vpns.values():
            vpn_tunnels.append(
                {
                    "kind": "IPsec VPN",
                    "name": item.name,
                    "attachment": item.bind_interface,
                    "peer": item.ike_gateway,
                    "ike_gateway": item.ike_gateway,
                    "ipsec_policy": item.ipsec_policy,
                    "crypto": item.ipsec_policy,
                    "topology": {
                        "traffic_selectors": _project(item.traffic_selectors),
                        "establish_tunnels": item.establish_tunnels,
                    },
                    "scope": scope,
                    "effective_state": state_index.state(
                        scope, ("security", "ipsec", "vpn", item.name)
                    ),
                    "provenance": _project(getattr(item, "provenance", None)),
                }
            )
    validation_rows = [
        {
            "severity": issue.severity,
            "domain": issue.category,
            "object_name": issue.object_name,
            "field": issue.field,
            "message": issue.message,
            "scope": issue.context or "root",
            "reference": issue.reference,
            "expected_type": issue.expected_type,
            "status": issue.code,
            "resolution_status": issue.resolution_status,
            "source_resolution": issue.source_resolution,
            "version_compatibility": issue.version_compatibility,
            "resolved_target": issue.candidate_target_paths[0]
            if issue.source_resolution == "RESOLVED_IN_SOURCE"
            else None,
            "candidate_target_paths": list(issue.candidate_target_paths),
        }
        for issue in result.validation.issues
    ]
    sections = {
        "interfaces": interfaces,
        "interface_topology": result.derived.interface_topology,
        "addresses": addresses,
        "address_groups": address_groups,
        "services": services,
        "service_groups": service_groups,
        "schedules": schedules,
        "policies": policies,
        "nat": nat,
        "routes": routes,
        "vpn_tunnels": vpn_tunnels,
        "vpn_phase2": [],
        "vpn_inspector": build_juniper_vpn_inspector(config, result.derived),
        "administrators": administrators,
        "login_classes": login_classes,
        "idp_policies": idp_policies,
        "idp_rules": idp_rules,
        "utm_policies": utm_policies,
        "utm_profiles": utm_profiles,
        "validation": validation_rows,
        "unresolved_references": [
            row
            for row in validation_rows
            if row.get("reference") and row["domain"] != "compatibility"
        ],
        "juniper_reference_compatibility": [
            row for row in validation_rows if row["domain"] == "compatibility"
        ],
    }
    sections.update(extra_sections)
    sections["extraction_coverage"] = [] if defer_details else list(command_coverage_rows(result.inventory_items))
    sections["source_inventory"] = [] if defer_details else list(inventory_diagnostic_rows(_project(result.inventory_items)))
    address_count = sum(
        len(book.addresses)
        for context in config.iter_contexts()
        for book in context.address_books.values()
    )
    address_group_count = sum(
        len(book.address_sets)
        for context in config.iter_contexts()
        for book in context.address_books.values()
    )
    policy_count = sum(
        len(context.policies) + len(context.global_policies)
        for context in config.iter_contexts()
    )
    full_effective_objects = () if defer_details else result.derived.effective_objects

    source_sections = _project(result.source_sections)
    review_required = _project(result.review_required)
    report = {
        "vendor": "juniper_srx",
        "hostname": config.hostname,
        "source_format": result.source_format,
        "summary": {
            "contexts": len(config.contexts),
            "groups": len(config.configuration_groups),
            "unsupported": len(config.unsupported_commands),
            "source_sections": len(result.source_sections),
            "extracted_sections": sum(
                item.status.value == "EXTRACTED" for item in result.source_sections
            ),
            "partial_sections": sum(
                item.status.value == "PARTIAL" for item in result.source_sections
            ),
            "source_only_sections": sum(
                item.status.value == "SOURCE_ONLY" for item in result.source_sections
            ),
            "unsupported_sections": sum(
                item.status.value == "UNSUPPORTED" for item in result.source_sections
            ),
            "parse_error_sections": sum(
                item.status.value == "PARSE_ERROR" for item in result.source_sections
            ),
            "reference_compatibility_count": len(
                sections["juniper_reference_compatibility"]
            ),
            "unresolved_references": len(sections["unresolved_references"]),
            "validation_errors": len(result.validation.errors),
            "validation_warnings": len(result.validation.warnings),
            "interfaces": len(result.derived.interface_topology),
            "policies": len(result.derived.policies),
            "nat_rule_sets": len(result.derived.nat_rule_sets),
            "dhcp_objects": len(result.derived.dhcp),
            "apbr_objects": len(result.derived.apbr),
            "remote_access_objects": len(result.derived.remote_access),
            "objects": {
                "interfaces": len(interfaces),
                "addresses": address_count if defer_details else len(addresses),
                "address_groups": address_group_count
                if defer_details
                else len(address_groups),
                "services": detail_counts.get("services", len(services)),
                "service_groups": detail_counts.get(
                    "service_groups", len(service_groups)
                ),
                "policies": policy_count if defer_details else len(policies),
                "nat": len(nat),
                "routes": len(routes),
            },
            "validation": {
                "issue_count": len(validation_rows),
                "severity_counts": {
                    "error": sum(row["severity"] == "error" for row in validation_rows),
                    "warning": sum(
                        row["severity"] == "warning" for row in validation_rows
                    ),
                },
            },
            "scopes": scopes,
        },
        "contexts": [
            {"name": item.name, "type": item.context_type}
            for item in config.iter_contexts()
        ],
        "source": {
            "hostname": config.hostname,
            "version": config.version,
            "time_zone": config.time_zone,
        },
        "source_sections": source_sections,
        **({} if defer_details else {"inventory": _project(result.inventory_items)}),
        "unsupported": _project(result.unsupported_items),
        "review_required": review_required,
        "relationships": _project(
            {
                "interfaces": result.derived.interface_topology,
                "zones": result.derived.zone_memberships,
                "routing_instances": result.derived.routing_instances,
                "policies": result.derived.policies,
                "nat": result.derived.nat_rule_sets,
                "vpn": result.derived.vpn_relationships,
                "dhcp": result.derived.dhcp,
                "access_profiles": result.derived.access_profiles,
                "firewall_users": result.derived.firewall_users,
                "apbr": result.derived.apbr,
                "remote_access": result.derived.remote_access,
                "interface_topology": result.derived.interface_topology,
                "policy_relationships": result.derived.policy_relationships,
                "nat_usage": result.derived.nat_usage,
                "nat_pool_usage": result.derived.nat_pool_usage,
                "vpn_graph": result.derived.vpn_graph,
                "secure_connect_graph": result.derived.secure_connect_graph,
                "apbr_graph": result.derived.apbr_graph,
                **(
                    {}
                    if defer_details
                    else {
                        "inheritance": result.derived.inheritance,
                        "inheritance_view": result.derived.inheritance_view,
                        "effective_objects": full_effective_objects,
                    }
                ),
                "activation_directives": result.derived.activation_directives,
            }
        ),
        "validation": _project(result.validation.issues),
        "semantic_validation": _project(
            tuple(
                issue
                for issue in result.validation.issues
                if issue.category != "extraction-coverage"
            )
        ),
        "extraction_review": review_required,
        "validation_summary": {
            "errors": len(result.validation.errors),
            "warnings": len(result.validation.warnings),
        },
        "validation_by_context": {
            context: _project(issues)
            for context, issues in sorted(issue_index.by_context.items())
        },
        "sections": sections,
    }
    if defer_details:
        sections.update(
            {
                "source_inventory": [],
                "effective_objects": [],
                "inheritance": [],
                "group_inheritance": [],
                "detailed_provenance": [],
            }
        )
        report["deferred_sections"] = {
            **detail_counts,
            **engineer_section_counts(config),
            "addresses": address_count,
            "address_groups": address_group_count,
            "policies": policy_count,
            "source_inventory": len(result.inventory_items),
            "extraction_coverage": len(result.inventory_items),
            "effective_objects": result.derived.effective_object_count,
            "inheritance": sum(
                len(result.derived.inheritance.get(key, ()))
                for key in ("effective_commands", "candidates")
            ),
            "group_inheritance": _inheritance_count(result.derived.inheritance_view),
            "detailed_provenance": _candidate_count(config),
        }
    else:
        sections["effective_objects"] = _project(
            [{"scope": item.get("context"), **item} for item in full_effective_objects]
        )
        for key in ("inheritance", "group_inheritance", "detailed_provenance"):
            sections[key] = _deferred_rows(result, key)
    return report
