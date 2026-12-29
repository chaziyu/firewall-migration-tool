from __future__ import annotations

from typing import TYPE_CHECKING, Any

from fwmigrate.analysis.traffic.checkpoint_route_lookup import configured_route_prefix, gateway_context

from ..export.excel_schema import SOURCE_SHEETS
from ..extraction.source_inventory import is_unsupported_inventory_item, inventory_extraction_status
from ..relationships.interface_topology_projection import build_checkpoint_topology_rows
from ..relationships.references import CPResolvedReference, iter_rule_references

if TYPE_CHECKING:
    from ..source_report import CheckPointSourceResult
from functools import partial

from .gaia import _build_gaia_sections
from .nat import build_nat_rows as _section_build_nat_rows
from .objects import build_address_groups_rows as _section_build_address_groups_rows
from .objects import build_addresses_rows as _section_build_addresses_rows
from .objects import build_service_groups_rows as _section_build_service_groups_rows
from .objects import build_services_rows as _section_build_services_rows
from .policies import build_policy_rows as _section_build_policy_rows
from .shared import _project, _refs, build_domain_names, display_scope
from .shared import ref_names as _section_ref_names
from .shared import reference_fields as _section_reference_fields
from .vpn import build_vpn_inspector_rows as _section_build_vpn_inspector_rows



def build_checkpoint_preview(
    result: CheckPointSourceResult,
    *,
    defer_details: bool = False,
    detail_section: str | None = None,
) -> dict[str, Any]:
    config, derived = result.config, result.derived
    from ..diagnostics import checkpoint_coverage_rows, checkpoint_inventory_rows
    if detail_section == "source_inventory":
        return {"rows": list(checkpoint_inventory_rows(result.source_inventory))}
    if detail_section == "extraction_coverage":
        return {"rows": list(checkpoint_coverage_rows(result.source_inventory))}
    domain_names = build_domain_names(config)

    def _display_scope(domain: str | None, domain_uid: str | None) -> str | None:
        return display_scope(domain, domain_uid, domain_names)

    ref_names = _section_ref_names

    # Build direct reference occurrences once per report request, and only
    # when a section needs them. Never infer references by matching names.
    incoming = None

    def incoming_for(item):
        nonlocal incoming
        if incoming is None:
            incoming = {}

            def add(owner, field, target, reference):
                if target is None:
                    return
                edge = {
                    "source_name": owner.name or owner.uid,
                    "scope_id": _display_scope(owner.domain, owner.domain_uid),
                    "reference_field": field,
                    "configured_name": reference,
                    "reference_type": owner.object_type or type(owner).__name__,
                    "resolution_status": "resolved",
                }
                incoming.setdefault(id(target), []).append(edge)

            for owner, field, resolution in iter_rule_references(
                config, derived.references
            ):
                if isinstance(resolution, CPResolvedReference):
                    add(owner, field, resolution.target, resolution.reference)
            for edge in derived.references.memberships:
                if edge.status == "resolved":
                    add(
                        edge.owner,
                        edge.source_field,
                        edge.resolved_target,
                        edge.member_reference,
                    )
        return incoming.get(id(item), [])

    reference_fields = partial(_section_reference_fields, incoming_for=incoming_for)

    build_policy_rows = partial(
        _section_build_policy_rows, config=config, derived=derived, ref_names=ref_names
    )

    build_addresses_rows = partial(
        _section_build_addresses_rows, config=config, reference_fields=reference_fields
    )

    build_address_groups_rows = partial(
        _section_build_address_groups_rows,
        config=config,
        ref_names=ref_names,
        reference_fields=reference_fields,
    )

    build_services_rows = partial(
        _section_build_services_rows, config=config, reference_fields=reference_fields
    )

    build_service_groups_rows = partial(
        _section_build_service_groups_rows,
        config=config,
        ref_names=ref_names,
        reference_fields=reference_fields,
    )

    build_nat_rows = partial(_section_build_nat_rows, config=config, derived=derived)

    build_vpn_inspector_rows = partial(
        _section_build_vpn_inspector_rows,
        derived=derived,
        ref_names=ref_names,
        reference_fields=reference_fields,
        domain_names=domain_names,
    )

    builders = {
        "policies": build_policy_rows,
        "addresses": build_addresses_rows,
        "address_groups": build_address_groups_rows,
        "services": build_services_rows,
        "service_groups": build_service_groups_rows,
        "nat": build_nat_rows,
        "checkpoint_vpn_inspector": build_vpn_inspector_rows,
    }
    if detail_section in builders:
        return {"rows": _project(builders[detail_section]())}

    address_fields = (
        "hosts",
        "networks",
        "address_ranges",
        "dns_domains",
        "wildcard_addresses",
        "dynamic_addresses",
        "updatable_objects",
    )
    deferred_source_fields = {
        *address_fields,
        "groups",
        "groups_with_exclusion",
        "services",
        "service_groups",
        "access_rules",
        "nat_rules",
    }
    source = {
        field: (
            []
            if defer_details and field in deferred_source_fields
            else [_project(item) for item in getattr(config, field)]
        )
        for field in SOURCE_SHEETS.values()
    }
    section_counts = {
        "addresses": sum(len(getattr(config, field)) for field in address_fields),
        "address_groups": len(config.groups) + len(config.groups_with_exclusion),
        "services": len(config.services),
        "service_groups": len(config.service_groups),
        "policies": len(derived.policy_traversal.entries),
        "nat": len(derived.nat.views),
        "checkpoint_vpn_inspector": len(derived.vpn_views.views),
    }

    nat = [] if defer_details else build_nat_rows()
    traversal = (
        []
        if defer_details
        else [
            {
                "package": e.package_name,
                "layer": e.layer_name,
                "section": e.section_name,
                "rule": e.rule_name,
                "source_rule_order": (
                    e.source_rule.rule_number
                    if e.source_rule.raw_extra.get("backup-ordering")
                    else e.rule_order
                ),
                "backup_ordering": e.source_rule.raw_extra.get("backup-ordering"),
                "derived_traversal_position": e.traversal_position,
                "parent_rule": e.parent_rule_uid,
                "inline_depth": e.inline_depth,
                "issues": [_project(i) for i in e.issues],
            }
            for e in derived.policy_traversal.entries
        ]
    )
    interfaces = [
        {
            "device": v.device_name,
            "device_kind": v.device_kind,
            "interface": v.interface_name,
            "resolved_zone": v.resolved_zone_name,
            "zone_assignment_source": v.zone_assignment_source,
            "management_source_present": v.management_source_present,
            "gaia_source_present": v.gaia_source_present,
            "issues": [_project(i) for i in v.issues],
        }
        for v in derived.interface_views.views
    ]
    vpn = [
        {
            "vpn_community": v.community_name,
            "community_type": v.community_type,
            "gateways": _refs(v.member_gateways),
            "clusters": _refs(v.member_clusters),
            "interoperable_devices": _refs(v.member_interoperable_devices),
            "centers": _refs(v.center_members),
            "satellites": _refs(v.satellite_members),
            "vpn_domains": _refs(v.vpn_domains),
            "vtis": _refs(v.vtis),
            "route_based": v.route_based,
            "community_uid": v.community_uid,
            "scope": _display_scope(
                getattr(v.community_source, "domain", None),
                getattr(v.community_source, "domain_uid", None),
            ),
            "encryption_method": getattr(v.community_source, "encryption_method", None),
            "ike_properties": _project(v.ike_properties),
            "ipsec_properties": _project(v.ipsec_properties),
            "issues": [_project(i) for i in v.issues],
        }
        for v in derived.vpn_views.views
    ]
    vpn_inspector = [] if defer_details else build_vpn_inspector_rows()
    def _format_ipv4(view):
        ip = view.explicit_ipv4
        if not ip or "/" in str(ip):
            return ip
        mask = getattr(view.gaia_source, "mask_length", None)
        if mask is None:
            mask = getattr(view.management_source, "ipv4_mask_length", None)
        return f"{ip}/{mask}" if mask is not None else ip

    interfaces = [
        {
            "name": v.interface_name,
            "display_name": v.interface_name,
            "kind": getattr(v.management_source, "interface_type", None)
            or v.device_kind,
            "device_kind": v.device_kind,
            "ip": [value for value in (_format_ipv4(v), v.explicit_ipv6) if value],
            "zone": [v.resolved_zone_name] if v.resolved_zone_name else [],
            "status": getattr(v.gaia_source, "state", None),
            "device_uid": v.device_uid,
            "parent": getattr(v.gaia_source, "parent_interface", None)
            or getattr(v.management_source, "parent_interface", None),
            "tag": (
                getattr(v.gaia_source, "vlan_id", None)
                if getattr(v.gaia_source, "vlan_id", None) is not None
                else getattr(v.management_source, "vlan_id", None)
            ),
            "aggregate_members": getattr(v.gaia_source, "bond_members", None)
            or getattr(v.management_source, "bond_members", None),
            "bond_mode": getattr(v.gaia_source, "bond_mode", None),
            "routing_instance": getattr(v.gaia_source, "routing_instance", None),
            "link_speed": getattr(v.gaia_source, "link_speed", None),
            "speed": getattr(v.gaia_source, "speed", None),
            "duplex": getattr(v.gaia_source, "duplex", None),
            "duplicity": getattr(v.gaia_source, "duplicity", None),
            "auto_negotiation": getattr(v.gaia_source, "auto_negotiation", None),
            "mtu": getattr(v.gaia_source, "mtu", None),
            "label": getattr(v.gaia_source, "label", None),
            "depend_on": getattr(v.gaia_source, "depend_on", None),
            "monitor_mode": getattr(v.gaia_source, "monitor_mode", None),
            "original_macaddr": getattr(v.gaia_source, "original_macaddr", None),
            "bond_group": getattr(v.gaia_source, "bond_group", None),
            "bond_member_of": getattr(v.gaia_source, "bond_member_of", None),
            "bond_ports": getattr(v.gaia_source, "bond_ports", None),
            "bond_lacp_rate": getattr(v.gaia_source, "bond_lacp_rate", None),
            "bond_xmit_hash_policy": getattr(v.gaia_source, "bond_xmit_hash_policy", None),
            "bond_mii_interval": getattr(v.gaia_source, "bond_mii_interval", None),
            "bond_up_delay": getattr(v.gaia_source, "bond_up_delay", None),
            "bond_down_delay": getattr(v.gaia_source, "bond_down_delay", None),
            "bond_primary": getattr(v.gaia_source, "bond_primary", None),
            "ipv6_mask_length": getattr(v.gaia_source, "ipv6_mask_length", None),
            "anti_spoofing": getattr(v.management_source, "anti_spoofing", None),
            "backup_native_interface_evidence": _project(
                getattr(v.management_source, "backup_native_interface_evidence", None)
            ),
            "backup_normalized_interface_evidence": _project(
                getattr(v.management_source, "backup_normalized_interface_evidence", None)
            ),
            "topology": v.topology,
            "ipv4_mask_length": getattr(v.gaia_source, "mask_length", None),
            "management_ipv4_mask_length": getattr(
                v.management_source, "ipv4_mask_length", None
            ),
            "scope": _display_scope(
                getattr(v.management_source or v.gaia_source, "domain", None),
                getattr(v.management_source or v.gaia_source, "domain_uid", None),
            ),
            "device": v.device_name or getattr(v.gaia_source, "gateway", None),
            "gateway_uid": getattr(v.gaia_source, "gateway_uid", None),
            "gateway_context": gateway_context(v.gaia_source)
            if v.gaia_source
            else None,
            "cluster_member": getattr(v.gaia_source, "cluster_member", None),
            "zone_assignment_source": v.zone_assignment_source,
            "management_source_present": v.management_source_present,
            "gaia_source_present": v.gaia_source_present,
            "review": [_project(i) for i in v.issues],
        }
        for v in derived.interface_views.views
    ]
    topology_rows = build_checkpoint_topology_rows(interfaces)
    addresses = [] if defer_details else build_addresses_rows()
    address_groups = [] if defer_details else build_address_groups_rows()
    services = [] if defer_details else build_services_rows()
    service_groups = [] if defer_details else build_service_groups_rows()
    schedules = [
        {"name": item.name, "value": _project(item), "scope": item.domain}
        for item in (*config.times, *config.time_groups)
    ]
    policies = [] if defer_details else build_policy_rows()
    routes = []
    for route in config.gaia_static_routes:
        for hop in route.next_hops or (None,):
            routes.append(
                {
                    "route_id": route.name,
                    "destination": configured_route_prefix(route),
                    "gateway": hop.gateway if hop else None,
                    "device": hop.interface if hop else None,
                    "distance": hop.priority if hop else None,
                    "priority": hop.priority if hop else None,
                    "next_hop_type": hop.next_hop_type if hop else None,
                    "next_hop_enabled": hop.enabled if hop else None,
                    "enabled": route.enabled,
                    "blackhole": hop.blackhole if hop else None,
                    "reject": hop.reject if hop else None,
                    "monitored_ip": hop.monitored_ip if hop else None,
                    "gateway_owner": route.gateway,
                    "gateway_uid": route.gateway_uid,
                    "gateway_context": gateway_context(route),
                    "cluster_member": route.cluster_member,
                    "status": "DISABLED" if route.enabled is False else "EXTRACTED",
                    "address_family": route.address_family,
                    "routing_instance": route.routing_instance,
                    "scope": _display_scope(route.domain, route.domain_uid),
                    "source_plane": route.source_plane,
                }
            )
    validation = [_project(item) for item in result.validation.issues]
    unresolved = [
        {
            "source_kind": getattr(item.source, "object_type", None),
            "source_name": getattr(item.source, "name", None),
            "source_field": item.source_field,
            "reference": item.reference,
            "status": item.status,
            "expected_kinds": [kind.value for kind in item.expected_kinds],
            "scope": _display_scope(item.scope, None),
        }
        for item in derived.broken_references
    ]
    unsupported_inventory = [
        item
        for item in result.source_inventory
        if is_unsupported_inventory_item(item)
    ]
    scopes = sorted(
        {
            item.domain
            for field in SOURCE_SHEETS.values()
            for item in getattr(config, field)
            if getattr(item, "domain", None)
        }
        | ({result.scope.selected_domain} if result.scope.selected_domain else set())
    )
    sections = {
        "interfaces": interfaces,
        "interface_topology": topology_rows,
        "addresses": addresses,
        "address_groups": address_groups,
        "services": services,
        "service_groups": service_groups,
        "schedules": schedules,
        "policies": policies,
        "nat": nat,
        "routes": routes,
        "vpn_tunnels": vpn,
        "vpn_phase2": [],
        "checkpoint_vpn_inspector": vpn_inspector,
        "validation": [
            {
                "severity": row.get("severity"),
                "domain": row.get("category"),
                "object_name": row.get("object_name"),
                "field": row.get("field"),
                "message": row.get("message"),
                "scope": row.get("scope"),
            }
            for row in validation
        ],
        "unresolved_references": unresolved,
    }
    # Promote existing typed records; source state remains unchanged.
    for key, field in (
        ("policy_packages", "policy_packages"),
        ("access_layers", "access_layers"),
        ("applications", "applications"),
        ("schedule_groups", "time_groups"),
        ("zones", "security_zones"),
        ("gateways", "gateways"),
        ("clusters", "clusters"),
        ("vpn_communities", "vpn_communities"),
        ("vpn_domains", "vpn_domains"),
        ("vtis", "vtis"),
        ("threat_profiles", "threat_profiles"),
        ("threat_rules", "threat_rules"),
        ("threat_exceptions", "threat_rule_exceptions"),
        ("threat_layers", "threat_layers"),
        ("https_inspection_rules", "https_inspection_rules"),
        ("implied_rules", "implied_rules"), ("mobile_access_rules", "mobile_access_rules"),
        ("management_users", "users"),
        ("user_groups", "user_groups"),
        ("access_roles", "access_roles"),
        ("management_administrators", "administrators"),
        ("permission_profiles", "permission_profiles"),
        ("dhcp_servers", "gaia_dhcp_servers"),
    ):
        records = getattr(config, field)
        if records:
            if key in {"threat_rules", "threat_exceptions", "https_inspection_rules", "implied_rules", "mobile_access_rules"}:
                rows = []
                for item in records:
                    row = {**_project(item), "scope": _display_scope(item.domain, item.domain_uid)}
                    if key == "implied_rules":
                        row["backup_captive_portal_enabled"] = item.raw_extra.get("backup-captive-portal-enabled")
                        row["backup_rule_source_fields"] = item.raw_extra.get("backup-source-fields")
                    for ref_field in (
                        "source", "destination", "service", "install_on", "vpn", "protected_scope",
                        "site_categories", "blades", "applications", "user_groups",
                    ):
                        val = getattr(item, ref_field, None)
                        if isinstance(val, (list, tuple)):
                            row[ref_field] = ref_names(val)
                        elif isinstance(val, dict) or hasattr(val, "uid"):
                            names = ref_names((val,))
                            row[ref_field] = names[0] if names else None
                    for single_ref in ("action", "track", "profile", "mobile_profile"):
                        val = getattr(item, single_ref, None)
                        if isinstance(val, dict) or hasattr(val, "uid"):
                            names = ref_names((val,))
                            row[single_ref] = names[0] if names else None
                        elif isinstance(val, (list, tuple)):
                            row[single_ref] = ref_names(val)
                    rows.append(row)
                sections[key] = rows
            else:
                sections[key] = [
                    {**_project(item), "scope": _display_scope(item.domain, item.domain_uid),
                     **({"membership_status": item.raw_extra["backup-membership-status"],
                         "distinguished_name": item.raw_extra.get("distinguished-name")}
                        if key == "user_groups" and item.raw_extra.get("backup-membership-status") else {})}
                    for item in records
                ]
    if result.collection:
        sections["collection_coverage"] = [
            {
                "command": item.command,
                "source_plane": item.source_plane,
                "scope": _display_scope(item.domain, item.domain_uid),
                "package": item.package,
                "layer": item.layer,
                "gateway": item.gateway,
                "status": item.status.value,
                "complete": item.complete,
                "error": item.error,
                "error_code": item.error_code,
            }
            for item in result.collection
        ]
    for key, rows in _build_gaia_sections(
        config, result.source_inventory, ref_names
    ).items():
        if rows:
            sections[key] = rows
    sections["extraction_coverage"] = list(checkpoint_coverage_rows(result.source_inventory))
    sections["source_inventory"] = [] if defer_details else list(checkpoint_inventory_rows(result.source_inventory))
    deferred_counts = dict(section_counts)
    if defer_details:
        deferred_counts["source_inventory"] = len(result.source_inventory)
        deferred_counts["extraction_coverage"] = len(sections["extraction_coverage"])
        sections["extraction_coverage"] = []
    return {
        "vendor": "checkpoint",
        "deferred_sections": {key: count for key, count in deferred_counts.items() if count} if defer_details else {},
        "summary": {
            "source_objects": sum(
                len(getattr(config, field)) for field in SOURCE_SHEETS.values()
            ),
            "derived_views": section_counts["nat"]
            + section_counts["policies"]
            + len(interfaces)
            + len(vpn),
            "validation_findings": len(result.validation.issues),
            "incomplete_collections": len(derived.collection_incomplete),
            "source_inventory_evidence": len(result.source_inventory),
            "unsupported_source_inventory": len(unsupported_inventory),
            "scope_ambiguous": bool(getattr(result.scope, "ambiguous", False)),
            "capabilities": {"SD-WAN": "No direct R81.00 equivalent"},
            "derived_source_complete": {
                "nat": derived.nat_completeness.complete,
                "policy": derived.policy_completeness.complete,
                "interfaces": derived.interface_completeness.complete,
                "vpn": derived.vpn_completeness.complete,
            },
            "derived_source_coverage_unknown": {
                "nat": derived.nat_completeness.unknown,
                "policy": derived.policy_completeness.unknown,
                "interfaces": derived.interface_completeness.unknown,
                "vpn": derived.vpn_completeness.unknown,
            },
            "objects": {
                "interfaces": len(interfaces),
                **section_counts,
                "routes": len(routes),
            },
            "validation": {
                "issue_count": len(validation),
                "severity_counts": {
                    "error": sum(
                        item.severity == "error" for item in result.validation.issues
                    ),
                    "warning": sum(
                        item.severity == "warning" for item in result.validation.issues
                    ),
                },
            },
            "scopes": _project(scopes),
        },
        "collection": [_project(item) for item in result.collection],
        "scope": _project(result.scope),
        "source": source,
        "derived": {
            "nat": _project(nat),
            "policy_traversal": _project(traversal),
            "interfaces": _project(interfaces),
            "vpn": _project(vpn),
            "completeness": {
                "nat": _project(derived.nat_completeness),
                "policy": _project(derived.policy_completeness),
                "interfaces": _project(derived.interface_completeness),
                "vpn": _project(derived.vpn_completeness),
            },
            "unresolved_references": [_project(i) for i in derived.broken_references],
        },
        "validation": validation,
        "source_inventory": [{**_project(i), "extraction_status": inventory_extraction_status(i)} for i in result.source_inventory],
        "unsupported": {
            "inventory": [_project(i) for i in unsupported_inventory],
            "collections": [_project(i) for i in result.collection if not i.complete],
        },
        "source_metadata": _project(result.source_metadata),
        "sections": _project(sections),
    }
