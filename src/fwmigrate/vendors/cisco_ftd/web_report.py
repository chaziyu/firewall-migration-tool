from __future__ import annotations

from typing import TYPE_CHECKING, Any

from .derived.reconciliation import (
    address_reconcile_key,
    build_reconciled_interfaces,
    group_reconcile_key,
    reconcile_named_records,
    service_reconcile_key,
)
from .fmc.resolution.report_views import build_fmc_resolved_views
from .reporting_counts import count_acp_rules, count_nat_rules
from .reference_reporting import reference_findings

if TYPE_CHECKING:
    from .source_report import FTDSourceResult

SI_RESOURCES = {"customsiurllists", "customsiiplists", "siurllists", "siurlfeeds", "siiplists", "siipfeeds"}
RESOURCE_SECTIONS = {
    "security_intelligence": {"IPListObject", "DNSListObject", "URLListObject", "SHAListObject"},
    "url_objects": {"URLObject"},
    "vpn_policy_settings": {"VPNPolicy", "VPNPeer"},
    "network_discovery": {"NetworkDiscovery"},
    "rule_classifications": {"RuleClassification"},
    "external_ca_metadata": {"PKI_ExternalCA"},
    "file_lists": {"FileList"},
    "geolocation_configuration": {"GeolocationConfiguration"},
    "url_reputation": {"URLReputation"},
}
TYPED_SECTIONS = (
    'intrusion_policies', 'network_analysis_policies', 'variable_sets',
    'dns_policies', 'file_policies', 'decryption_policies',
    'security_intelligence_policies', 'access_control_policies', 'prefilter_policies',
    'prefilter_rules', 'identity_policies', 'realms',
    'url_categories', 'security_zones', 'ra_vpn_policies',
    'ra_vpn_connection_profiles', 'group_policies', 'ike_policies',
    'ipsec_proposals', 'access_control_logging_settings',
)
BACKUP_DETAIL_SECTIONS = (*TYPED_SECTIONS, "fmc_coverage", "inspection_policies", *RESOURCE_SECTIONS,
                          "archived_vpn_evidence", "archived_ha_evidence", "archived_interface_evidence", "system_settings")


def _public_source_metadata(config):
    metadata = {key: value for key, value in config.source_metadata.items()
                if key not in {"lina_unmapped_definitions", "lina_vpn_evidence", "lina_interface_reconciliation"}}
    if config.source_plane == "fmc-backup":
        links = metadata.get("revision_link_evidence")
        if isinstance(links, dict) and "links" in links:
            metadata["revision_link_evidence"] = {key: value for key, value in links.items() if key != "links"}
            metadata["revision_link_evidence"]["link_count"] = len(links["links"])
        manager = metadata.get("manager_link_evidence")
        if isinstance(manager, dict) and "references" in manager:
            metadata["manager_link_evidence"] = {key: value for key, value in manager.items() if key != "references"}
            metadata["manager_link_evidence"]["reference_count"] = len(manager["references"])
    return metadata


def _coverage(config, counts):
    if config.source_plane != "fmc-backup":
        for part in config.collection_metadata.parts:
            status = ("CONFIRMED EMPTY" if part.complete and part.count == 0 else
                      "COMPLETE" if part.complete else "PARTIAL" if part.count else "UNAVAILABLE")
            yield {"name": part.name, "count": part.count, "status": status, "source_plane": config.source_plane}
        return
    # An absent family in a deployment subset is never proof of emptiness.
    for key, count in {**counts, "vpn_tunnels": len(config.s2s_vpn_topologies) + len(config.s2s_vpn_endpoints)}.items():
        if key == "inspection_policies":
            continue
        yield {"name": key.replace("_", " ").title(), "count": count,
               "status": "PARTIAL" if count else "UNAVAILABLE",
               "source_plane": "fmc-backup-lina" if key in {"archived_vpn_evidence", "archived_interface_evidence"}
               else "fmc-backup-vms" if key in {"vpn_policy_settings", "ra_vpn_policies", "ra_vpn_connection_profiles",
                                              "group_policies", "ike_policies", "ipsec_proposals", "vpn_tunnels"}
               else config.source_plane}
    for part in config.collection_metadata.parts:
        if part.complete and part.count == 0:
            yield {"name": part.name, "count": 0, "status": "CONFIRMED EMPTY", "source_plane": config.source_plane}


def _typed_rows(config, section):
    from fwmigrate.sanitization.secret_redaction import sanitize_source_attributes

    excluded = {"name", "source_plane", "source_context", "source_id", "raw_lines", "raw_extra"}
    if section == "access_control_policies":
        excluded.add("rules")
    for item in getattr(config, section):
        details = sanitize_source_attributes(item.model_dump(mode="json", exclude_none=True, exclude=excluded))
        if item.raw_extra and (config.source_plane == "fmc-backup" or section in {
                "security_intelligence_policies", "access_control_logging_settings"}):
            details["settings"] = sanitize_source_attributes(item.raw_extra)
        rules = getattr(item, "rules", None)
        row = {"name": item.name if item.source_attributes.get("source_name_explicit", True) else None,
               "source_id": item.source_id, "source_plane": item.source_plane,
               "scope": item.source_context, "details": details}
        if rules is not None:
            row["rule_count"] = len(rules)
        for key in ("enabled", "snort_version", "action", "realm_type", "position", "policy_name"):
            if (value := getattr(item, key, None)) is not None:
                row[key] = value
        for key in ("dns_policy", "prefilter_policy", "network_analysis_policy", "identity_policy"):
            if ref := getattr(item, key, None):
                row[key] = ref.name or ref.source_id
        yield row


def _backup_detail_rows(config, section):
    if section in TYPED_SECTIONS:
        return list(_typed_rows(config, section))
    if section == "fmc_coverage":
        return list(_coverage(config, _section_counts(config)))
    if section == "system_settings":
        return [{"name": item.name, "setting": item.setting, "values": item.values,
                 "source_plane": item.source_attributes.get("source_plane", config.source_plane),
                 "source_attributes": item.source_attributes} for item in config.management_settings]
    if config.source_plane != "fmc-backup":
        if section == "security_intelligence":
            return [{"name": item.name, "source_id": item.source_id, "source_plane": item.source_plane,
                     "type": item.source_attributes["resource_type"], "details": item.raw_extra}
                    for item in config.native_resources if item.source_attributes.get("resource_type") in SI_RESOURCES]
        return []
    if section == "inspection_policies":
        prefilter_rules = {}
        for rule in config.prefilter_rules:
            parent = rule.source_attributes.get("parent_policy_id")
            if parent:
                prefilter_rules.setdefault(parent, []).append(rule)
        rows = []
        for kind, records in (("Intrusion", config.intrusion_policies),
                              ("Network analysis", config.network_analysis_policies),
                              ("DNS", config.dns_policies), ("Identity", config.identity_policies),
                              ("Prefilter", config.prefilter_policies), ("Variable set", config.variable_sets)):
            for item in records:
                details = {"policy": item.raw_extra, "attributes": item.source_attributes}
                if kind == "Intrusion":
                    details["snort_version"] = item.snort_version
                rules = (prefilter_rules.get(item.source_id, []) if kind == "Prefilter"
                         else getattr(item, "rules", None))
                if rules is not None:
                    details["rules"] = [rule.model_dump(exclude_none=True) for rule in rules]
                rows.append({"name": item.name, "source_id": item.source_id, "policy_type": kind,
                             "source_plane": item.source_plane, "scope": item.source_context, "details": details})
        return rows
    if section in RESOURCE_SECTIONS:
        return [{"name": item.name, "source_id": item.source_id,
                 "type": item.source_attributes.get("native_type") or item.source_attributes.get("resource_type"),
                 "details": item.raw_extra, "source_plane": item.source_plane,
                 "parent_policy_name": item.source_attributes.get("parent_policy_name")
                 or item.source_attributes.get("parent_topology_name"),
                 "source_attributes": item.source_attributes}
                for item in config.native_resources if item.source_attributes.get("resource_type") in RESOURCE_SECTIONS[section]]
    if section == "archived_vpn_evidence":
        return config.source_metadata.get("lina_vpn_evidence", [])
    if section == "archived_ha_evidence":
        return config.source_metadata.get("archived_device_evidence", {}).get("ha_records", [])
    if section == "archived_interface_evidence":
        return config.source_metadata.get("lina_interface_reconciliation", [])
    return []


def _section_counts(config):
    backup_section_counts = {}
    if config.source_plane == "fmc-backup":
        backup_section_counts = {
            "inspection_policies": sum(len(getattr(config, name)) for name in (
                "intrusion_policies", "network_analysis_policies", "dns_policies", "identity_policies",
                "prefilter_policies", "variable_sets")),
            **{section: sum(item.source_attributes.get("resource_type") in kinds for item in config.native_resources)
               for section, kinds in RESOURCE_SECTIONS.items()},
            "archived_vpn_evidence": len(config.source_metadata.get("lina_vpn_evidence", [])),
            "archived_ha_evidence": len(config.source_metadata.get("archived_device_evidence", {}).get("ha_records", [])),
            "archived_interface_evidence": len(config.source_metadata.get("lina_interface_reconciliation", [])),
            "system_settings": len(config.management_settings),
        }
    else:
        backup_section_counts["security_intelligence"] = sum(
            item.source_attributes.get("resource_type") in SI_RESOURCES for item in config.native_resources)
    backup_section_counts.update({key: len(getattr(config, key)) for key in TYPED_SECTIONS})
    backup_section_counts["system_settings"] = len(config.management_settings)
    return backup_section_counts


def build_ftd_preview(
    result: FTDSourceResult,
    *,
    defer_details: bool = False,
    detail_section: str | None = None,
) -> dict[str, Any]:
    config = result.config
    if detail_section == "unresolved_references":
        return {"rows": list(reference_findings(result.derived.unresolved_references))}
    if detail_section in BACKUP_DETAIL_SECTIONS:
        return {"rows": _backup_detail_rows(config, detail_section)}

    def value(item):
        if item is None:
            return None
        if hasattr(item, "model_dump"):
            return item.model_dump(mode="python", exclude_none=True)
        if isinstance(item, dict):
            return item
        return item

    def source_name(item):
        if item is None:
            return None
        attributes = getattr(item, "source_attributes", {}) or {}
        return item.name if attributes.get("source_name_explicit", True) else None

    name_by_id: dict[str, str] = {}
    if detail_section != "addresses":
        for coll in (
            config.network_addresses,
            config.network_groups,
            config.protocol_port_objects,
            config.port_object_groups,
            config.security_zones,
            config.applications,
            config.url_categories,
            config.intrusion_policies,
            config.file_policies,
            config.variable_sets,
            config.time_ranges,
            config.device_interfaces,
            config.dns_policies,
            config.identity_policies,
            config.prefilter_policies,
            config.network_analysis_policies,
            config.group_policies,
            config.ra_vpn_policies,
            config.ra_vpn_connection_profiles,
            config.address_pools,
            config.certificates,
            config.certificate_maps,
            config.realms,
        ):
            for obj in coll:
                sid = getattr(obj, "source_id", None)
                oname = getattr(obj, "name", None)
                if sid and oname and sid not in name_by_id:
                    name_by_id[sid] = oname

    def ref(item):
        if item is None:
            return None
        if isinstance(item, str):
            return name_by_id.get(item, item)
        if isinstance(item, dict):
            sid = item.get("source_id") or item.get("id")
            return item.get("name") or item.get("value") or (name_by_id.get(sid) if sid else None) or sid or item
        sid = getattr(item, "source_id", None)
        return getattr(item, "name", None) or getattr(item, "value", None) or (name_by_id.get(sid) if sid else None) or sid

    def selector(items):
        if config.source_plane == "fmc-backup" and items is None:
            return ["Unknown"]
        return [ref(item) for item in items or ()]

    def scope(item):
        return getattr(item, "source_context", None) or getattr(item, "domain_id", None) or getattr(item, "device_id", None)

    def scope_details(item):
        attributes = getattr(item, "source_attributes", {}) or {}
        return {
            "source_context": getattr(item, "source_context", None),
            "domain_id": getattr(item, "domain_id", None) or attributes.get("domain_id"),
            "device_id": getattr(item, "device_id", None) or attributes.get("device_id"),
            "device_name": attributes.get("device_name"),
            "virtual_router_id": attributes.get("virtual_router_id"),
            "virtual_router_name": attributes.get("virtual_router_name"),
            "parent_policy_id": attributes.get("parent_policy_id") or getattr(item, "policy_id", None),
            "parent_policy_name": attributes.get("parent_policy_name") or getattr(item, "policy_name", None),
        }

    def build_acp_policy_rows() -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for policy in config.access_control_policies:
            policy_id = policy.source_id
            policy_name = source_name(policy)
            for index, rule in enumerate(policy.rules or (), 1):
                details = scope_details(rule)
                rows.append({
                    "policy_id": policy_id,
                    "policy_name": policy_name,
                    "rule_id": rule.source_id,
                    "position": rule.position,
                    "collection_order": rule.collection_order or index,
                    "name": source_name(rule),
                    "source_addresses": selector(rule.source_networks),
                    "destination_addresses": selector(rule.destination_networks),
                    "source_interfaces": selector(rule.source_zones),
                    "destination_interfaces": selector(rule.destination_zones),
                    "source_ports": selector(rule.source_ports),
                    "services": selector(rule.destination_ports),
                    "applications": [ref(item) for item in (rule.applications or ()) if ref(item)],
                    "urls": [ref(item) for item in (rule.urls or ()) if ref(item)],
                    "schedule": ref(rule.time_range),
                    "action": rule.action,
                    "default_action": ref(policy.default_action) if policy.default_action else None,
                    "enabled": rule.enabled,
                    "intrusion_policy": ref(rule.intrusion_policy) if rule.intrusion_policy else None,
                    "variable_set": ref(rule.variable_set) if rule.variable_set else None,
                    "file_policy": ref(rule.file_policy) if rule.file_policy else None,
                    "logging": rule.logging,
                    "section": rule.section,
                    "category": rule.category,
                    "source_plane": rule.source_plane,
                    "scope": scope(rule),
                    "scope_details": details,
                    **details,
                })
        return rows

    if detail_section == "policies":
        return {"rows": build_acp_policy_rows()}

    def generated_name(name):
        return (config.source_plane == "fmc-backup" and isinstance(name, str)
                and name.casefold().startswith(("fmc_inline_src_rule_", "fmc_inline_dst_rule_")))

    is_fmc_backup = config.source_plane == "fmc-backup"
    # Count canonical rows with only the fields required by reconciliation
    # and scope collection. Full detail rows are built only when requested.
    compact = defer_details and detail_section is None

    def address_rows():
        rows = []
        for item in config.network_addresses:
            if detail_section == "generated_objects" and not generated_name(source_name(item)):
                continue
            row = {
                "source_id": item.source_id, "name": source_name(item),
                "value": item.value if compact else value(item.value),
                "scope": scope(item), "source_plane": item.source_plane,
            }
            if not compact:
                details = scope_details(item)
                row.update(type=item.address_type, address_family=item.address_family,
                           scope_details=details, **details)
            rows.append(row)
        return reconcile_named_records(rows, is_fmc_backup=is_fmc_backup, key_fn=address_reconcile_key)

    def group_rows():
        rows = []
        for item in config.network_groups:
            if detail_section == "generated_objects" and not generated_name(source_name(item)):
                continue
            row = {
                "source_id": item.source_id, "name": source_name(item),
                "members": [ref(member) for member in (*(item.members or ()), *(item.literal_members or ()))],
                "scope": scope(item), "source_plane": item.source_plane,
            }
            if not compact:
                details = scope_details(item)
                row.update(scope_details=details, **details)
            rows.append(row)
        return reconcile_named_records(rows, is_fmc_backup=is_fmc_backup, key_fn=group_reconcile_key)

    if detail_section == "addresses":
        return {"rows": [row for row in address_rows() if not generated_name(row.get("name"))]}
    if detail_section == "address_groups":
        return {"rows": [row for row in group_rows() if not generated_name(row.get("name"))]}
    addresses = address_rows()
    address_groups = group_rows()
    if detail_section == "generated_objects":
        return {"rows": [{**row, "object_kind": kind}
                         for kind, rows in (("Address", addresses), ("Group", address_groups)) for row in rows]}

    interfaces = build_reconciled_interfaces(
        config,
        scope_fn=scope,
        scope_details_fn=scope_details,
        ref_fn=ref,
        source_name_fn=source_name,
    )
    services = []
    for item in config.protocol_port_objects:
        details = scope_details(item)
        services.append({
            "source_id": item.source_id,
            "name": source_name(item), "protocol": item.protocol,
            "port": item.ports or item.port or item.end_port,
            "scope": scope(item), "scope_details": details, **details,
            "source_plane": item.source_plane,
        })
    services = reconcile_named_records(services, is_fmc_backup=is_fmc_backup, key_fn=service_reconcile_key)
    service_groups = []
    for item in config.port_object_groups:
        details = scope_details(item)
        service_groups.append({
            "source_id": item.source_id,
            "name": source_name(item), "members": [ref(member) for member in item.members or ()],
            "scope": scope(item), "scope_details": details, **details,
            "source_plane": item.source_plane,
        })
    service_groups = reconcile_named_records(service_groups, is_fmc_backup=is_fmc_backup, key_fn=group_reconcile_key)
    schedules = []
    for item in config.time_ranges:
        details = scope_details(item)
        schedules.append({
            "name": source_name(item), "value": value(item), "scope": scope(item),
            "scope_details": details, **details, "source_plane": item.source_plane,
        })
    policies = [] if defer_details else build_acp_policy_rows()
    svc_def_by_name = {
        obj.name: f"{obj.name} ({obj.protocol} {obj.ports or obj.port or ''})".strip()
        for obj in config.protocol_port_objects
        if obj.name and obj.protocol and (obj.ports or obj.port)
    }

    def _nat_svc(field_val):
        label = ref(field_val)
        if isinstance(label, str) and label.startswith("SVC_") and label in svc_def_by_name:
            return svc_def_by_name[label]
        return label

    nat_rows = []
    for policy in config.nat_policies:
        synthetic = policy.source_attributes.get("synthetic_container")
        policy_id = None if synthetic else policy.source_id
        policy_name = None if synthetic else source_name(policy)
        nat_seq = 0
        for collection, rules in (("manual-before-auto", policy.manual_rules_before_auto),
                                  ("auto", policy.auto_rules), ("manual-after-auto", policy.manual_rules_after_auto),
                                  ("unclassified-manual", policy.unclassified_manual_rules), ("fdm", policy.rules)):
            for rule in rules or ():
                nat_seq += 1
                original = [ref(getattr(rule, field, None)) for field in
                            ("original_source", "original_destination", "original_network", "owning_network")]
                translated = [ref(getattr(rule, field, None)) for field in
                              ("translated_source", "translated_destination", "translated_network")]
                orig_svcs = [_nat_svc(getattr(rule, field, None)) for field in
                             ("original_source_port", "original_destination_port", "original_source_service", "original_destination_service")]
                trans_svcs = [_nat_svc(getattr(rule, field, None)) for field in
                              ("translated_source_port", "translated_destination_port", "translated_source_service", "translated_destination_service")]
                orig_list = [item for item in original if item]
                trans_list = [item for item in translated if item]
                orig_svc_list = [item for item in orig_svcs if item]
                trans_svc_list = [item for item in trans_svcs if item]
                details = scope_details(rule)
                nat_pos = getattr(rule, "position", None)
                if nat_pos is None and collection != "auto":
                    nat_pos = nat_seq
                nat_seq_val = getattr(rule, "sequence", None)
                if nat_seq_val is None and collection != "auto":
                    nat_seq_val = nat_seq
                nat_rows.append({"policy_id": policy_id,
                                 "policy_name": policy_name,
                                 "rule_id": rule.source_id, "name": source_name(rule),
                                 "position": nat_pos,
                                 "sequence": nat_seq_val,
                                 "translation_type": getattr(rule, "nat_type", None) or getattr(rule, "rule_type", None),
                                 "original_addresses": orig_list,
                                 "translated_addresses": trans_list,
                                 "original_services": orig_svc_list,
                                 "translated_services": trans_svc_list,
                                 "service_translation": bool(orig_svc_list != trans_svc_list),
                                 "unchanged_service": bool(orig_svc_list and orig_svc_list == trans_svc_list),
                                 "ingress_interfaces": [ref(rule.source_interface)] if getattr(rule, "source_interface", None) else [],
                                 "egress_interfaces": [ref(rule.destination_interface)] if getattr(rule, "destination_interface", None) else [],
                                 "identity_nat": bool(orig_list and orig_list == trans_list),
                                 "interface_pat": "interface" in trans_list,
                                 "source_kind": collection, "source_plane": rule.source_plane,
                                 "source_order": getattr(rule, "observed_collection_order", None), "scope": scope(rule),
                                 "scope_details": details, **details})
    route_sources = {
        (route.source_id, route.device_id, route.virtual_router): route
        for route in config.routes if route.source_id is not None
    }
    routes = []
    for item in result.derived.normalized_routes:
        source_route = route_sources.get((item.source_id, item.device_id, item.virtual_router))
        details = scope_details(source_route) if source_route is not None else {
            "source_context": None, "domain_id": None, "device_id": item.device_id,
            "device_name": None, "virtual_router_id": None, "virtual_router_name": item.virtual_router,
            "parent_policy_id": None, "parent_policy_name": None,
        }
        routes.append({
            "route_id": item.source_id or item.source_name,
            "source_id": item.source_id,
            "name": source_name(source_route) if source_route is not None else item.source_name,
            "destination": item.normalized_destination or item.configured_destination,
            "configured_destination": item.configured_destination, "gateway": item.gateway,
            "device": item.device_id or item.virtual_router, "distance": None,
            "status": "EXTRACTED" if item.normalized_destination else "REVIEW",
            "review": [item.issue] if item.issue else [],
            "scope": scope(source_route) if source_route is not None else item.device_id or item.virtual_router,
            "scope_details": details, **details,
        })
    vpn_tunnels = []
    endpoints_by_topo: dict[str, list[Any]] = {}
    for item in config.s2s_vpn_endpoints:
        topo_id = item.source_attributes.get("parent_topology_id")
        if topo_id:
            endpoints_by_topo.setdefault(topo_id, []).append(item)
    for item in config.s2s_vpn_topologies:
        details = scope_details(item)
        topo_endpoints = endpoints_by_topo.get(item.source_id or "", [])
        peer_names = [source_name(ep) for ep in topo_endpoints if source_name(ep)]
        protected_nets = [
            pol.get("network-id")
            for ep in topo_endpoints
            for pol in (ep.raw_extra or {}).get("policies", ())
            if isinstance(pol, dict) and pol.get("type") == "ProtectedNetwork" and pol.get("network-id")
        ]
        vpn_tunnels.append({
            "kind": "Site-to-site",
            "name": source_name(item),
            "peer": ", ".join(peer_names) if peer_names else None,
            "endpoints": peer_names,
            "protected_networks": [name_by_id.get(nid, nid) for nid in protected_nets],
            "source_plane": item.source_plane,
            "scope": scope(item),
            "scope_details": details,
            **details,
        })
    for item in config.s2s_vpn_endpoints:
        if item.source_attributes.get("parent_topology_id") and config.source_plane == "fmc-backup":
            continue
        details = scope_details(item)
        vpn_tunnels.append({"kind": "Site-to-site endpoint", "name": source_name(item), "peer": value(item),
                            "source_plane": item.source_plane, "scope": scope(item), "scope_details": details,
                            **details})
    validation = [{"severity": item.severity, "domain": item.category, "object_name": item.source_object,
                   "source_id": item.source_id, "field": None, "message": item.message,
                   "source_context": item.source_context, "domain_id": item.domain_id,
                   "device_id": item.device_id,
                   "scope": item.source_context or item.domain_id or item.device_id}
                  for item in result.validation.issues]
    unresolved = [] if defer_details else list(reference_findings(result.derived.unresolved_references))
    def generated(row):
        return generated_name(row.get("name"))

    generated_count = sum(generated(row) for rows in (addresses, address_groups) for row in rows)
    generated_objects = [] if defer_details else [{**row, "object_kind": kind}
                         for kind, rows in (("Address", addresses), ("Group", address_groups))
                         for row in rows if generated(row)]
    scope_values = {row["scope"] for rows in (interfaces, addresses, address_groups, services, service_groups, policies, nat_rows, routes, vpn_tunnels)
                    for row in rows if row.get("scope")}
    if defer_details:
        for policy in config.access_control_policies:
            for rule in policy.rules or ():
                if (rule_scope := scope(rule)):
                    scope_values.add(rule_scope)
    scopes = sorted(scope_values)
    user_addresses = [row for row in addresses if not generated(row)]
    user_address_groups = [row for row in address_groups if not generated(row)]
    sections = {"interfaces": interfaces, "interface_topology": interfaces,
                "addresses": [] if defer_details else user_addresses,
                "address_groups": [] if defer_details else user_address_groups,
                "services": services, "service_groups": service_groups,
                "schedules": schedules, "policies": policies, "nat": nat_rows, "routes": routes,
                "vpn_tunnels": vpn_tunnels, "vpn_phase2": [], "validation": validation,
                "unresolved_references": unresolved}
    if generated_objects and not defer_details:
        sections["generated_objects"] = generated_objects
    backup_section_counts = _section_counts(config)
    if config.source_plane in {"fmc-backup", "fmc-rest-bundle"}:
        backup_section_counts["fmc_coverage"] = sum(1 for _ in _coverage(config, backup_section_counts))
    if not defer_details:
        for section, count in backup_section_counts.items():
            if count:
                sections[section] = _backup_detail_rows(config, section)
    resolved_views = build_fmc_resolved_views(result) if config.source_plane == "fmc-rest-bundle" else None
    acp_rule_count = count_acp_rules(config)
    return {
        "vendor": "cisco_ftd",
        "input_source_type": config.input_source_type,
        "source_plane": config.source_plane,
        "summary": {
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
            "interfaces": len(config.device_interfaces) + len(config.source_interfaces) + len(config.interfaces),
            "routes": len(config.routes) + len(config.static_routes),
            "access_control_policies": len(config.access_control_policies),
            "access_control_default_actions": len(config.access_control_default_actions),
            "access_control_logging_settings": len(config.access_control_logging_settings),
            "security_intelligence_policies": len(config.security_intelligence_policies),
            "access_policy_inheritance_settings": len(config.access_policy_inheritance_settings),
            "policy_assignments": len(config.policy_assignments),
            "acp_rules": acp_rule_count,
            "nat_policies": len(config.nat_policies),
            "nat_rules": count_nat_rules(config),
            "time_ranges": len(config.time_ranges), "intrusion_policies": len(config.intrusion_policies),
            "intrusion_rule_groups": len(config.intrusion_rule_groups),
            "intrusion_rule_behaviors": len(config.intrusion_rule_behaviors),
            "intrusion_rule_overrides": len(config.intrusion_rule_overrides),
            "file_policies": len(config.file_policies),
            "file_rules": sum(len(item.rules or []) for item in config.file_policies),
            "decryption_policies": len(config.decryption_policies),
            "decryption_rules": sum(len(item.rules or []) for item in config.decryption_policies),
            "dns_policies": len(config.dns_policies),
            "dns_rules": sum(len(item.rules or []) + len(item.block_rules or []) for item in config.dns_policies), "fmc_users": len(config.fmc_users),
            "fmc_user_roles": len(config.fmc_user_roles), "realms": len(config.realms),
            "realm_user_groups": len(config.realm_user_groups), "realm_users": len(config.realm_users),
            "local_realm_users": len(config.local_realm_users),
            "s2s_vpn_topologies": len(config.s2s_vpn_topologies),
            "s2s_vpn_endpoints": len(config.s2s_vpn_endpoints),
            "ikev1_policies": sum(item.ike_version == "IKEv1" for item in config.ike_policies),
            "ikev2_policies": sum(item.ike_version == "IKEv2" for item in config.ike_policies),
            "ikev1_ipsec_proposals": sum(item.ike_version == "IKEv1" for item in config.ipsec_proposals),
            "ikev2_ipsec_proposals": sum(item.ike_version == "IKEv2" for item in config.ipsec_proposals),
            "ra_vpn_policies": len(config.ra_vpn_policies),
            "ra_vpn_connection_profiles": len(config.ra_vpn_connection_profiles),
            "virtual_routers": len(config.virtual_routers), "policy_based_routes": len(config.policy_based_routes),
            "ecmp_zones": len(config.ecmp_zones), "sla_monitors": len(config.sla_monitors),
            "certificates": len(config.certificates), "certificate_maps": len(config.certificate_maps),
            "certificate_enrollments": len(config.certificate_enrollments), "address_pools": len(config.address_pools),
            "group_policies": len(config.group_policies), "s2s_ike_settings": len(config.s2s_ike_settings),
            "s2s_ipsec_settings": len(config.s2s_ipsec_settings), "s2s_advanced_settings": len(config.s2s_advanced_settings),
            "ra_vpn_children": sum(map(len, (config.ra_vpn_ipsec_settings, config.ldap_attribute_maps,
                config.ra_vpn_load_balance_settings, config.ra_vpn_address_assignment_settings,
                config.secure_client_settings, config.ra_vpn_ipsec_crypto_maps))),
            "prefilter_policies": len(config.prefilter_policies), "prefilter_rules": len(config.prefilter_rules),
            "network_analysis_policies": len(config.network_analysis_policies),
            "identity_policies": len(config.identity_policies),
            "inspector_configs": len(config.inspector_configs),
            "dhcp_servers": len(config.dhcp_servers), "native_resources": len(config.native_resources),
            "dhcp_relay_settings": len(config.dhcp_relay_settings),
            "objects": {"interfaces": len(interfaces), "addresses": len(user_addresses),
                        "address_groups": len(user_address_groups), "services": len(services),
                        "service_groups": len(service_groups), "policies": acp_rule_count,
                        "nat": len(nat_rows), "routes": len(routes)},
            "validation": {"issue_count": len(validation),
                           "severity_counts": {"error": sum(item["severity"] == "error" for item in validation),
                                               "warning": sum(item["severity"] == "warning" for item in validation),
                                               "info": sum(item["severity"] == "info" for item in validation)}},
            "scopes": scopes,
        },
        "source_metadata": _public_source_metadata(config),
        "fmc_resolution": resolved_views,
        "capability_coverage": config.source_metadata.get("coverage", {}),
        "source_plane_completeness": result.derived.source_plane_completeness,
        "collection_completeness": {
            "provided": config.collection_metadata.provided,
            "status": config.collection_metadata.status if config.collection_metadata.provided else "NOT_PROVIDED",
            "parts": [
                {"name": part.name, "status": part.status, "complete": part.complete,
                 "count": part.count, "failure_reason": part.failure_reason}
                for part in config.collection_metadata.parts
            ],
        },
        "interface_topology": [{"name": item.name, "device_id": item.device_id, "kind": item.kind, "parent": item.parent,
            "aggregate": item.aggregate, "physical_interfaces": item.physical_interfaces}
            for item in result.derived.interface_topology.interfaces],
        "normalized_routes": [item.__dict__ for item in result.derived.normalized_routes],
        "unresolved_references": unresolved,
        "identity_relationships": result.derived.identity_relationships,
        "vpn_relationships": result.derived.vpn_relationships,
        "ra_vpn_relationships": result.derived.ra_vpn_relationships,
        "ra_vpn": {name: [item.model_dump(exclude_none=True) for item in getattr(config, name)]
            for name in ("ra_vpn_policies", "ra_vpn_connection_profiles", "group_policies",
                         "address_pools", "certificates", "certificate_maps", "secure_client_settings",
                         "ra_vpn_address_assignment_settings", "ra_vpn_ipsec_settings")},
        "inspection_relationships": result.derived.inspection_relationships,
        "policy_relationships": result.derived.policy_relationships,
        "unsupported": config.unsupported_evidence,
        "validation": [issue.__dict__ for issue in result.validation.issues],
        "sections": sections,
    }


__all__ = ["build_ftd_preview"]
