from __future__ import annotations

from typing import TYPE_CHECKING, Any

from ..derived.reconciliation import (
    build_reconciled_interfaces,
    build_ftd_topology_rows,
)
from ..fmc.resolution.report_views import build_fmc_resolved_views
from ..reference_reporting import reference_findings
from ..reporting_counts import count_acp_rules, count_nat_rules
from .network import build_route_rows
from .objects import build_service_sections
from .policies import build_nat_rows
from .vpn import build_vpn_rows

if TYPE_CHECKING:
    from ..source_report import FTDSourceResult
from functools import partial

from .backup_evidence import _backup_detail_rows
from .coverage import BACKUP_DETAIL_SECTIONS, _coverage, _section_counts
from .objects import address_rows as _section_address_rows
from .objects import group_rows as _section_group_rows
from .policies import _nat_svc as _section__nat_svc
from .policies import build_acp_policy_rows as _section_build_acp_policy_rows
from .shared import _public_source_metadata, reference_names, without_internal_source_provenance
from .shared import generated_name as _section_generated_name
from .shared import ref as _section_ref
from .shared import references_for as _section_references_for
from .shared import scope as _section_scope
from .shared import scope_details as _section_scope_details
from .shared import selector as _section_selector
from .shared import source_name as _section_source_name
from .shared import value as _section_value


def _build_ftd_preview(
    result: FTDSourceResult,
    *,
    defer_details: bool = False,
    detail_section: str | None = None,
) -> dict[str, Any]:
    config = result.config
    inventory = getattr(result, "inventory_items", None)
    if inventory is None:
        from ..source_inventory import build_ftd_source_inventory

        inventory = build_ftd_source_inventory(config)
    if detail_section == "source_inventory" and config.source_plane != "fmc-backup":
        from fwmigrate.extraction.diagnostics import inventory_diagnostic_rows
        from ..diagnostics import _safe_evidence

        return {"rows": list(inventory_diagnostic_rows(_safe_evidence(item.model_dump(mode="json")) for item in inventory))}
    if detail_section == "extraction_coverage" and config.source_plane != "fmc-backup":
        from fwmigrate.extraction.diagnostics import inventory_coverage_rows, inventory_diagnostic_rows

        return {"rows": list(inventory_coverage_rows(inventory_diagnostic_rows(
            item.model_dump(mode="json", exclude={"commands", "children", "source_attributes"}) for item in inventory)))}
    if detail_section == "source_inventory" and config.source_plane == "fmc-backup":
        from ..diagnostics import fmc_inventory_rows

        return {"rows": list(fmc_inventory_rows(config, inventory, result.derived))}
    if detail_section == "extraction_coverage" and config.source_plane == "fmc-backup":
        from ..diagnostics import fmc_coverage_rows

        return {"rows": list(fmc_coverage_rows(config))}
    if detail_section == "unresolved_references":
        return {"rows": list(reference_findings(result.derived.unresolved_references))}
    if detail_section in BACKUP_DETAIL_SECTIONS:
        return {
            "rows": _backup_detail_rows(
                config, detail_section, getattr(result, "derived", None)
            )
        }

    value = _section_value

    source_name = _section_source_name

    is_fmc_backup = config.source_plane == "fmc-backup"
    name_by_id = reference_names(config, include_references=detail_section != "addresses",
                                 derived=getattr(result, "derived", None))

    ref = partial(_section_ref, name_by_id=name_by_id)

    selector = partial(_section_selector, config=config, ref=ref)

    scope = _section_scope

    scope_details = _section_scope_details

    build_acp_policy_rows = partial(
        _section_build_acp_policy_rows,
        config=config,
        is_fmc_backup=is_fmc_backup,
        ref=ref,
        result=result,
        scope=scope,
        scope_details=scope_details,
        selector=selector,
        source_name=source_name,
    )

    if detail_section == "policies":
        return {"rows": build_acp_policy_rows()}

    generated_name = partial(_section_generated_name, config=config)

    # Count canonical rows with only the fields required by reconciliation
    # and scope collection. Full detail rows are built only when requested.
    compact = defer_details and detail_section is None

    references_for = partial(
        _section_references_for,
        compact=compact,
        is_fmc_backup=is_fmc_backup,
        result=result,
    )

    address_rows = partial(
        _section_address_rows,
        compact=compact,
        config=config,
        detail_section=detail_section,
        generated_name=generated_name,
        is_fmc_backup=is_fmc_backup,
        references_for=references_for,
        result=result,
        scope=scope,
        scope_details=scope_details,
        source_name=source_name,
        value=value,
    )

    group_rows = partial(
        _section_group_rows,
        compact=compact,
        config=config,
        detail_section=detail_section,
        generated_name=generated_name,
        is_fmc_backup=is_fmc_backup,
        ref=ref,
        references_for=references_for,
        scope=scope,
        scope_details=scope_details,
        source_name=source_name,
    )

    if detail_section == "addresses":
        return {
            "rows": [
                row for row in address_rows() if not generated_name(row.get("name"))
            ]
        }
    if detail_section == "address_groups":
        return {
            "rows": [row for row in group_rows() if not generated_name(row.get("name"))]
        }
    addresses = address_rows()
    address_groups = group_rows()
    if detail_section == "generated_objects":
        return {
            "rows": [
                {**row, "object_kind": kind}
                for kind, rows in (("Address", addresses), ("Group", address_groups))
                for row in rows
            ]
        }

    interfaces = build_reconciled_interfaces(
        config,
        scope_fn=scope,
        scope_details_fn=scope_details,
        ref_fn=ref,
        source_name_fn=source_name,
    )
    services, service_groups, schedules = build_service_sections(
        config,
        scope_details,
        references_for,
        source_name,
        scope,
        value,
        is_fmc_backup,
        ref,
    )
    policies = [] if defer_details else build_acp_policy_rows()
    svc_def_by_name = {
        obj.name: f"{obj.name} ({obj.protocol} {obj.ports or obj.port or ''})".strip()
        for obj in config.protocol_port_objects
        if obj.name and obj.protocol and (obj.ports or obj.port)
    }

    _nat_svc = partial(
        _section__nat_svc,
        is_fmc_backup=is_fmc_backup,
        ref=ref,
        svc_def_by_name=svc_def_by_name,
    )

    nat_rows = build_nat_rows(
        config, source_name, ref, _nat_svc, is_fmc_backup, scope_details, scope,
        getattr(getattr(result, "derived", None), "nat_evidence", None)
    )
    routes = build_route_rows(
        config, is_fmc_backup, result, scope_details, source_name, scope
    )
    vpn_tunnels = build_vpn_rows(
        config, scope_details, source_name, name_by_id, is_fmc_backup, scope, value
    )
    validation = [
        {
            "severity": item.severity,
            "domain": item.category,
            "object_name": item.source_object,
            **(
                {
                    "category": "References"
                    if item.category.endswith("-reference")
                    else "Extraction Coverage"
                    if item.category == "unsupported"
                    else "Configuration Findings"
                }
                if is_fmc_backup
                else {}
            ),
            "source_id": item.source_id,
            "field": None,
            "message": item.message,
            "source_context": item.source_context,
            "domain_id": item.domain_id,
            "device_id": item.device_id,
            "scope": item.source_context or item.domain_id or item.device_id,
            **({"reference_evidence": list(reference_findings((result.derived.unresolved_references[item.reference_index],)))[0]}
               if item.reference_index is not None else {}),
        }
        for item in result.validation.issues
    ]
    unresolved = (
        []
        if defer_details
        else list(reference_findings(result.derived.unresolved_references))
    )

    def generated(row):
        return generated_name(row.get("name"))

    generated_count = sum(
        generated(row) for rows in (addresses, address_groups) for row in rows
    )
    generated_objects = (
        []
        if defer_details
        else [
            {**row, "object_kind": kind}
            for kind, rows in (("Address", addresses), ("Group", address_groups))
            for row in rows
            if generated(row)
        ]
    )
    scope_values = {
        row["scope"]
        for rows in (
            interfaces,
            addresses,
            address_groups,
            services,
            service_groups,
            policies,
            nat_rows,
            routes,
            vpn_tunnels,
        )
        for row in rows
        if row.get("scope")
    }
    if defer_details:
        for policy in config.access_control_policies:
            for rule in policy.rules or ():
                if rule_scope := scope(rule):
                    scope_values.add(rule_scope)
    scopes = sorted(scope_values)
    user_addresses = [row for row in addresses if not generated(row)]
    user_address_groups = [row for row in address_groups if not generated(row)]
    sections = {
        "interfaces": interfaces,
        "interface_topology": build_ftd_topology_rows(interfaces),
        "addresses": [] if defer_details else user_addresses,
        "address_groups": [] if defer_details else user_address_groups,
        "services": services,
        "service_groups": service_groups,
        "schedules": schedules,
        "policies": policies,
        "nat": nat_rows,
        "routes": routes,
        "vpn_tunnels": vpn_tunnels,
        "vpn_phase2": [],
        "validation": validation,
        "_diagnostic_references_in_findings": True,
        "source_inventory": [],
        "extraction_coverage": [],
        "unresolved_references": unresolved,
    }
    if generated_objects and not defer_details:
        sections["generated_objects"] = generated_objects
    backup_section_counts = _section_counts(config)
    if config.source_plane == "fmc-backup":
        from ..diagnostics import fmc_inventory_count

        backup_section_counts["source_inventory"] = fmc_inventory_count(config, inventory)
    else:
        backup_section_counts["source_inventory"] = len(inventory)
        backup_section_counts["extraction_coverage"] = len({(item.source_path, item.source_context) for item in inventory})
    if config.source_plane == "fmc-backup":
        from ..diagnostics import fmc_coverage_rows

        backup_section_counts["extraction_coverage"] = sum(1 for _ in fmc_coverage_rows(config))
    if config.source_plane in {"fmc-backup", "fmc-rest-bundle"}:
        backup_section_counts["fmc_coverage"] = sum(
            1 for _ in _coverage(config, backup_section_counts)
        )
    if not defer_details:
        for section, count in backup_section_counts.items():
            if count and section not in {"source_inventory", "extraction_coverage"}:
                sections[section] = _backup_detail_rows(config, section, result.derived)
        if config.source_plane == "fmc-backup":
            from ..diagnostics import fmc_coverage_rows, fmc_inventory_rows

            sections["extraction_coverage"] = list(fmc_coverage_rows(config))
            sections["source_inventory"] = list(fmc_inventory_rows(config, inventory, result.derived))
        else:
            from fwmigrate.extraction.diagnostics import inventory_coverage_rows, inventory_diagnostic_rows
            from ..diagnostics import _safe_evidence

            sections["source_inventory"] = list(inventory_diagnostic_rows(
                _safe_evidence(item.model_dump(mode="json")) for item in inventory))
            sections["extraction_coverage"] = list(inventory_coverage_rows(sections["source_inventory"]))
    resolved_views = (
        build_fmc_resolved_views(result)
        if config.source_plane == "fmc-rest-bundle"
        else None
    )
    acp_rule_count = count_acp_rules(config)
    return {
        "vendor": "cisco_ftd",
        "input_source_type": config.input_source_type,
        "source_plane": config.source_plane,
        "source_version": config.version if config.source_plane == "ftd-cli" else None,
        "summary": {
            "source_inventory_count": backup_section_counts.get("source_inventory", len(inventory)),
            "diagnostic_coverage_count": backup_section_counts.get("extraction_coverage", 0),
            "generated_objects": generated_count,
            "backup_section_counts": backup_section_counts,
            "unresolved_references": len(result.derived.unresolved_references),
            "network_addresses": len(config.network_addresses),
            "network_address_overrides": len(config.network_address_overrides),
            "network_groups": len(config.network_groups),
            "protocol_port_objects": len(config.protocol_port_objects),
            "port_object_groups": len(config.port_object_groups),
            "applications": len(config.applications),
            "security_zones": len(config.security_zones),
            "interfaces": len(config.device_interfaces)
            + len(config.source_interfaces)
            + len(config.interfaces),
            "routes": len(config.routes) + len(config.static_routes),
            "access_control_policies": len(config.access_control_policies),
            "access_control_default_actions": len(
                config.access_control_default_actions
            ),
            "access_control_logging_settings": len(
                config.access_control_logging_settings
            ),
            "security_intelligence_policies": len(
                config.security_intelligence_policies
            ),
            "access_policy_inheritance_settings": len(
                config.access_policy_inheritance_settings
            ),
            "policy_assignments": len(config.policy_assignments),
            "acp_rules": acp_rule_count,
            "nat_policies": len(config.nat_policies),
            "nat_rules": count_nat_rules(config),
            "time_ranges": len(config.time_ranges),
            "intrusion_policies": len(config.intrusion_policies),
            "intrusion_rule_groups": len(config.intrusion_rule_groups),
            "intrusion_rule_behaviors": len(config.intrusion_rule_behaviors),
            "intrusion_rule_overrides": len(config.intrusion_rule_overrides),
            "file_policies": len(config.file_policies),
            "file_rules": sum(len(item.rules or []) for item in config.file_policies),
            "decryption_policies": len(config.decryption_policies),
            "decryption_rules": sum(
                len(item.rules or []) for item in config.decryption_policies
            ),
            "dns_policies": len(config.dns_policies),
            "dns_rules": sum(
                len(item.rules or []) + len(item.block_rules or [])
                for item in config.dns_policies
            ),
            "fmc_users": len(config.fmc_users),
            "fmc_user_roles": len(config.fmc_user_roles),
            "realms": len(config.realms),
            "realm_user_groups": len(config.realm_user_groups),
            "realm_users": len(config.realm_users),
            "local_realm_users": len(config.local_realm_users),
            "s2s_vpn_topologies": len(config.s2s_vpn_topologies),
            "s2s_vpn_endpoints": len(config.s2s_vpn_endpoints),
            "ikev1_policies": sum(
                item.ike_version == "IKEv1" for item in config.ike_policies
            ),
            "ikev2_policies": sum(
                item.ike_version == "IKEv2" for item in config.ike_policies
            ),
            "ikev1_ipsec_proposals": sum(
                item.ike_version == "IKEv1" for item in config.ipsec_proposals
            ),
            "ikev2_ipsec_proposals": sum(
                item.ike_version == "IKEv2" for item in config.ipsec_proposals
            ),
            "ra_vpn_policies": len(config.ra_vpn_policies),
            "ra_vpn_connection_profiles": len(config.ra_vpn_connection_profiles),
            "virtual_routers": len(config.virtual_routers),
            "policy_based_routes": len(config.policy_based_routes),
            "ecmp_zones": len(config.ecmp_zones),
            "sla_monitors": len(config.sla_monitors),
            "certificates": len(config.certificates),
            "certificate_maps": len(config.certificate_maps),
            "certificate_enrollments": len(config.certificate_enrollments),
            "address_pools": len(config.address_pools),
            "group_policies": len(config.group_policies),
            "s2s_ike_settings": len(config.s2s_ike_settings),
            "s2s_ipsec_settings": len(config.s2s_ipsec_settings),
            "s2s_advanced_settings": len(config.s2s_advanced_settings),
            "ra_vpn_children": sum(
                map(
                    len,
                    (
                        config.ra_vpn_ipsec_settings,
                        config.ldap_attribute_maps,
                        config.ra_vpn_load_balance_settings,
                        config.ra_vpn_address_assignment_settings,
                        config.secure_client_settings,
                        config.ra_vpn_ipsec_crypto_maps,
                    ),
                )
            ),
            "prefilter_policies": len(config.prefilter_policies),
            "prefilter_rules": len(config.prefilter_rules),
            "network_analysis_policies": len(config.network_analysis_policies),
            "identity_policies": len(config.identity_policies),
            "inspector_configs": len(config.inspector_configs),
            "dhcp_servers": len(config.dhcp_servers),
            "native_resources": len(config.native_resources),
            "dhcp_relay_settings": len(config.dhcp_relay_settings),
            "objects": {
                "interfaces": len(interfaces),
                "addresses": len(user_addresses),
                "address_groups": len(user_address_groups),
                "services": len(services),
                "service_groups": len(service_groups),
                "policies": acp_rule_count,
                "nat": len(nat_rows),
                "routes": len(routes),
            },
            "validation": {
                "issue_count": len(validation),
                "severity_counts": {
                    "error": sum(item["severity"] == "error" for item in validation),
                    "warning": sum(
                        item["severity"] == "warning" for item in validation
                    ),
                    "info": sum(item["severity"] == "info" for item in validation),
                },
            },
            "scopes": scopes,
        },
        "source_metadata": _public_source_metadata(config, result),
        "fmc_resolution": resolved_views,
        "capability_coverage": config.source_coverage.model_dump(mode="python", exclude_unset=True),
        "source_plane_completeness": result.derived.source_plane_completeness,
        "collection_completeness": {
            "provided": config.collection_metadata.provided,
            "status": config.collection_metadata.status
            if config.collection_metadata.provided
            else "NOT_PROVIDED",
            "parts": [
                {
                    "name": part.name,
                    "status": part.status,
                    "complete": part.complete,
                    "count": part.count,
                    "failure_reason": part.failure_reason,
                }
                for part in config.collection_metadata.parts
            ],
        },
        "interface_topology": [
            {
                "name": item.name,
                "device_id": item.device_id,
                "kind": item.kind,
                "parent": item.parent,
                "aggregate": item.aggregate,
                "physical_interfaces": item.physical_interfaces,
            }
            for item in result.derived.interface_topology.interfaces
        ],
        "normalized_routes": [
            item.__dict__ for item in result.derived.normalized_routes
        ],
        "unresolved_references": unresolved,
        "identity_relationships": result.derived.identity_relationships,
        "vpn_relationships": result.derived.vpn_relationships,
        "ra_vpn_relationships": result.derived.ra_vpn_relationships,
        "ra_vpn": {
            name: [item.model_dump(exclude_none=True) for item in getattr(config, name)]
            for name in (
                "ra_vpn_policies",
                "ra_vpn_connection_profiles",
                "group_policies",
                "address_pools",
                "certificates",
                "certificate_maps",
                "secure_client_settings",
                "ra_vpn_address_assignment_settings",
                "ra_vpn_ipsec_settings",
            )
        },
        "inspection_relationships": result.derived.inspection_relationships,
        "policy_relationships": result.derived.policy_relationships,
        "unsupported": config.unsupported_evidence,
        "validation": [issue.__dict__ for issue in result.validation.issues],
        "sections": sections,
    }


def build_ftd_preview(
    result: FTDSourceResult,
    *,
    defer_details: bool = False,
    detail_section: str | None = None,
) -> dict[str, Any]:
    """Build the public preview without exposing internal source locators."""

    return without_internal_source_provenance(
        _build_ftd_preview(result, defer_details=defer_details, detail_section=detail_section)
    )
