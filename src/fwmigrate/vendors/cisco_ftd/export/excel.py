from __future__ import annotations

from collections import Counter
from itertools import chain
from functools import partial

from pathlib import Path
import json
from typing import Any, Iterator
from fwmigrate.sanitization.secret_redaction import sanitize_source_attributes

from fwmigrate.source_reporting.excel_lifecycle import new_report_workbook, report_workbook, save_report_workbook
from fwmigrate.source_reporting.options import ExcelExportProfile
from fwmigrate.source_reporting.excel_topology import topology_rows
from fwmigrate.source_reporting.excel_style import append_report_row, excel_safe_value, finish_report_workbook, write_report_summary
from fwmigrate.source_reporting.collection_excel import collection_summary, write_collection_evidence
from fwmigrate.source_reporting.engineer_excel import write_findings_summary
from ..derived.reconciliation import (
    address_reconcile_key,
    fqdn_evidence,
    fqdn_cli_candidate,
    build_reconciled_interfaces,
    build_ftd_topology_rows,
    group_evidence,
    group_reconcile_key,
    reconciliation_scope,
    reconcile_named_records,
)
from ..fmc.resolution.report_views import build_fmc_resolved_views
from .excel_schema import (ACP_EVIDENCE_COLUMNS, BACKUP_COLUMN_ORDER, BACKUP_COLUMNS,
                           BACKUP_REQUIRED_COLUMNS, BACKUP_SHEET_ORDER, SHEET_HEADERS, SHEET_ORDER)
from fwmigrate.source_reporting.cell_values import prepare_report_columns
from ..reference_reporting import reference_findings
from ..address_semantics import classify_address
from ..certificate_reporting import external_ca_rows
from ..web_report.shared import (reference_names, ref as report_ref, source_name as _source_name, scope,
                                 scope_details, value, selector, without_internal_source_provenance)
from ..web_report.policies import build_acp_policy_rows, archived_auto_nat_services
from ..web_report.objects import build_service_sections


def _text(value: Any) -> Any:
    if isinstance(value, dict) or isinstance(value, (list, tuple)) and (
        not value or any(isinstance(item, (dict, list, tuple)) or item is None for item in value)
    ):
        value = json.dumps(value, ensure_ascii=False, default=str)
    elif isinstance(value, (list, tuple)):
        value = ", ".join(str(item) for item in value)
    return excel_safe_value(value)


def _cli_source_rows(config: Any, derived=None):
    bindings = {row["line"]: row for row in getattr(derived, "acl_bindings", ())}
    for kind, records in (("Interface", config.interfaces), ("Route", config.static_routes),
                          ("Management Setting", config.management_settings)):
        for item in records:
            if kind == "Management Setting" and item.source_attributes.get("source_plane") == "fmc-backup":
                continue
            start = item.source_attributes.get("source_line_number")
            line_count = len(getattr(item, "raw_lines", ())) or 1
            values = without_internal_source_provenance(
                sanitize_source_attributes(item.model_dump(mode="json"))
            )
            if kind == "Route" and item.source_attributes.get("source_plane") == "fmc-backup-lina":
                values["route_source_evidence"] = getattr(derived, "route_evidence", {}).get("lina", {}).get(start)
            if kind == "Management Setting" and item.source_attributes.get("source_plane") == "fmc-backup-lina":
                if evidence := getattr(derived, "policy_map_evidence", {}).get(start):
                    values["policy_map_evidence"] = evidence
                binding = bindings.get(start)
                if binding:
                    values["acl_binding_evidence"] = binding
            yield (kind, _source_name(item), item.source_attributes.get("source_plane", config.source_plane),
                   item.source_attributes.get("source_context"), start,
                   item.source_attributes.get("source_line_end", start + line_count - 1 if start is not None else None), values)
    if config.source_plane == "fmc-backup":
        metadata = config.source_metadata
        identity = config.device_identity_evidence
        for row in identity.ownership_crosswalk if identity else ():
            projected = row.model_dump(mode="python", exclude_unset=True)
            yield ("Archived Device Ownership", None, "fmc-backup", None, row.device_uuid, None, projected)
        nat = getattr(derived, "nat_evidence", {})
        for side, entries in nat.items():
            for identifier, evidence in entries.items():
                yield (f"Archived {side.upper()} NAT", None, "fmc-backup-vms" if side == "vms" else "fmc-backup-lina",
                       None, identifier, identifier if side == "lina" else None,
                       {"nat_source_evidence": evidence})
        for item in config.routes:
            if item.source_plane == "fmc-backup-vms":
                yield ("Archived VMS Route", _source_name(item), item.source_plane, item.source_context,
                       item.source_id, None, {"route_source_evidence": getattr(derived, "route_evidence", {})
                                             .get("vms", {}).get(item.source_id)})
        for record in metadata.get("lina_interface_reconciliation", []):
            line = record.get("source_line_number")
            yield ("Archived Interface Reconciliation", record.get("name"), "fmc-backup-lina",
                   record.get("native_source_context"), line, line, record)
        acl = getattr(derived, "acl_evidence", {})
        context = f"archive:{metadata.get('archive_id')}/revision:{metadata.get('revision')}"
        for entry in metadata.get("lina_acl_rows", ()):
            line = entry["line"]
            evidence = acl.get(entry["rule_id"], {})
            yield ("Archived ACL Statement", None, "fmc-backup-lina", context, line, line,
                   {**entry, "status": evidence.get("status"), "owner_kind": evidence.get("owner_kind")})
        for entry in metadata.get("lina_acl_unidentified", ()):
            line = entry["line"]
            yield ("Archived ACL without ID", None, "fmc-backup-lina", context, line, line,
                   {**entry, "status": "NO_RULE_ID"})
        system = metadata.get("lina_system_evidence")
        if system:
            yield ("Archived System", None, "fmc-backup-lina", None, None, None, system)
        for record in getattr(derived, "archived_vpn_rows", ()) or metadata.get("lina_vpn_evidence", []):
            line = record.get("source_line_number")
            yield ("Archived VPN Statement", record.get("name") or record.get("interface"),
                   "fmc-backup-lina", None, line, line, record)
    if config.management_settings and config.source_plane != "fmc-backup":
        yield ("Management State", None, config.source_plane, None, None, None,
               {field: getattr(config, field) for field in (
                   "cmi_enabled", "management_ipv4", "management_netmask", "management_gateway",
                   "management_dns_servers", "ssh_access_list", "diagnostic_interface")})


def _refs(values: Any) -> Any:
    if values is None:
        return None
    if isinstance(values, dict):
        return values
    return [item.model_dump(exclude_none=True) if hasattr(item, "model_dump") else item for item in values]


def _ra_ref(value: Any) -> Any:
    if value is None:
        return None
    if hasattr(value, "name"):
        return value.name or value.value or value.source_id
    if isinstance(value, dict):
        return value.get("name") or value.get("value") or value.get("source_id") or value
    return value


def _ra_refs(values: Any) -> Any:
    if values is None:
        return None
    if isinstance(values, dict):
        return values
    items = [_ra_ref(item) for item in values]
    return [item for item in items if item is not None] or None


def _nat_ref(value: Any) -> Any:
    if isinstance(value, dict):
        return value.get("name") or value.get("id") or str(value)
    if hasattr(value, "name"):
        return value.name or value.source_id or getattr(value, "value", None)
    return value


def _nat_row(policy: Any, rule: Any, section: str | None, kind: str) -> tuple[Any, ...]:
    fdm = kind == "fdm" or hasattr(rule, "rule_type")
    synthetic = policy.source_attributes.get("synthetic_container")
    return (None if synthetic else _source_name(policy), _source_name(rule), rule.source_id,
        getattr(rule, "rule_type", None) if fdm else kind, rule.enabled,
        None if fdm else getattr(rule, "section", None) or section,
        getattr(rule, "sequence", None) if fdm else getattr(rule, "position", getattr(rule, "order", None)),
        _nat_ref(getattr(rule, "source_interface", None)), _nat_ref(getattr(rule, "destination_interface", None)),
        _nat_ref(getattr(rule, "original_source", None) or getattr(rule, "original_network", None)),
        _nat_ref(getattr(rule, "translated_source", None) or getattr(rule, "translated_network", None)),
        _nat_ref(getattr(rule, "original_destination", None)), _nat_ref(getattr(rule, "translated_destination", None)),
        _nat_ref(getattr(rule, "original_source_service", None) or getattr(rule, "original_source_port", None)),
        _nat_ref(getattr(rule, "translated_source_service", None) or getattr(rule, "translated_source_port", None)),
        _nat_ref(getattr(rule, "original_destination_service", None) or getattr(rule, "original_destination_port", None)),
        _nat_ref(getattr(rule, "translated_destination_service", None) or getattr(rule, "translated_destination_port", None)),
        getattr(rule, "nat_type", None), getattr(rule, "interface_pat", None), getattr(rule, "dns", None),
        getattr(rule, "route_lookup", None), getattr(rule, "no_proxy_arp", None),
        getattr(rule, "proxy_arp", None), rule.source_plane, rule.source_context,
        rule.raw_extra, _nat_ref(getattr(rule, "service", None)),
        getattr(rule, "source_translation_mode", None), getattr(rule, "destination_translation_mode", None),
        getattr(rule, "observed_collection_order", None),
        "Unverified" if rule.source_plane == "fmc-backup-lina" else None,
        *(archived_auto_nat_services(rule) if kind == "auto" else (None, None, None)))


def _inspection_rows(config: Any, completeness: dict[str, str] | None = None,
                     parent_names=None) -> Iterator[tuple[Any, ...]]:
    def structured(value):
        if isinstance(value, dict):
            for key in ("attributes", "rule_attributes"):
                attributes = value.get(key)
                if isinstance(attributes, dict) and "source_provenance" in attributes:
                    value[key] = {
                        field: item for field, item in attributes.items() if field != "source_provenance"
                    }
        value = without_internal_source_provenance(value)
        return value if config.source_plane == "fmc-backup" else json.dumps(value, default=str)

    groups = (("File", "filepolicies", config.file_policies, ()),
              ("Decryption", "decryptionpolicies", config.decryption_policies,
               ("default_action", "undecryptable_action", "advanced_settings")),
              ("DNS", "dnspolicies", config.dns_policies, ("default_action", "umbrella_settings")))

    def collection_status(policy, family, rules_fields, rules):
        if completeness is None:
            return "UNKNOWN" if rules is None else "PRESENT" if rules else "KNOWN EMPTY"
        if not config.collection_metadata.provided:
            return "UNKNOWN" if rules is None else "PRESENT" if rules else "KNOWN EMPTY"
        policy_id = policy.source_id
        if policy_id is None:
            return "UNKNOWN"
        states = [completeness.get(f"collection:{family}/{policy_id}/{field}") for field in rules_fields]
        if not states or any(state is None for state in states):
            return "UNKNOWN"
        if "partial" in states or ("failed" in states and any(state != "failed" for state in states)):
            return "PARTIAL"
        if all(state == "failed" for state in states):
            return "FAILED"
        if all(state == "known-empty" for state in states):
            return "KNOWN EMPTY"
        return "PRESENT"

    for kind, family, policies, behavior_fields in groups:
        for policy in policies:
            rules = policy.rules
            rule_entries = [(rule, "rules") for rule in rules or []]
            rule_families = ("rules", "block_rules") if kind == "DNS" else ("rules",)
            if kind == "DNS":
                rule_entries.extend((rule, "block_rules") for rule in policy.block_rules or [])
            status = collection_status(policy, family, rule_families, rules)
            for rule, rule_family in rule_entries or [(None, None)]:
                condition_fields = {} if rule is None else rule.model_dump(exclude_none=True, exclude={
                    "name", "source_id", "source_plane", "source_context", "domain_id", "device_id",
                    "explicit_fields", "source_attributes", "raw_extra", "parent_policy_id", "parent_policy_name",
                    "position", "collection_order", "enabled", "action"})
                behavior = {field: getattr(policy, field) for field in behavior_fields
                            if getattr(policy, field) is not None}
                yield (kind, _source_name(policy), policy.source_id, _source_name(rule) if rule else None,
                    rule.source_id if rule else None, status,
                    rule.position if rule else None, rule.collection_order if rule else None,
                    rule.enabled if rule else None, rule.action if rule else None,
                    structured(condition_fields), structured(behavior),
                    structured({"policy": policy.raw_extra, "rule": rule.raw_extra if rule else {}}),
                    policy.source_plane, policy.source_context,
                    rule.source_attributes.get("rule_family") if rule else None)
    for kind, policies in (("Intrusion", config.intrusion_policies),
                           ("Network analysis", config.network_analysis_policies),
                           ("Identity", config.identity_policies), ("Prefilter", config.prefilter_policies),
                           ("Variable set", config.variable_sets)):
        for policy in policies:
            key = (policy.source_context, policy.domain_id, policy.device_id, policy.source_id)
            parent_name = (parent_names or {}).get(key)
            rules = [rule for rule in config.prefilter_rules
                     if policy.source_id and rule.source_attributes.get("parent_policy_id") == policy.source_id
                     ] if kind == "Prefilter" else []
            rules.sort(key=lambda rule: rule.position or 0)
            for rule in rules or [None]:
                yield (kind, _source_name(policy), policy.source_id, _source_name(rule) if rule else None,
                    rule.source_id if rule else None, "ARCHIVED_UNVERIFIED", rule.position if rule else None,
                    None, None, rule.action if rule else None, structured(rule.conditions) if rule else None,
                    None, structured({"policy": policy.raw_extra, "attributes": policy.source_attributes,
                                      **({"resolved_base_policy_name": parent_name} if parent_name else {}),
                                      **({"rule_attributes": rule.source_attributes,
                                              **({"rule": rule.raw_extra}
                                                 if getattr(config, "source_plane", None) == "fmc-backup" else {})
                                          } if rule else {})}), policy.source_plane, policy.source_context, None)
    for rule in getattr(config, "prefilter_rules", ()):
        if getattr(config, "source_plane", None) != "fmc-backup" or rule.source_attributes.get("parent_policy_id"):
            continue
        yield ("Prefilter", None, None, _source_name(rule), rule.source_id,
               rule.source_attributes.get("assignment_status", "UNASSIGNED"), rule.position,
               None, None, rule.action, structured(rule.conditions), None,
               structured({"rule": rule.raw_extra, "rule_attributes": rule.source_attributes}),
               rule.source_plane, rule.source_context, None)
    return


def export_ftd_excel(
    result: Any, output: Any, *, profile: ExcelExportProfile | str = ExcelExportProfile.FULL,
    source_name: str | None = None, collection_status: str | None = None,
    collection_parts: Any = (), collection_warnings: Any = (),
) -> Any:
    profile = ExcelExportProfile(profile)
    with report_workbook(new_report_workbook(write_only=True)) as workbook:
        config = result.config
        derived = getattr(result, "derived", None)
        inventory_items = getattr(result, "inventory_items", None)
        if inventory_items is None:
            from ..source_inventory import build_ftd_source_inventory
            inventory_items = build_ftd_source_inventory(config)
        topologies = {(item.device_id or "", item.name): item for item in getattr(getattr(derived, "interface_topology", None), "interfaces", ())}
        normalized_routes = {}
        for item in getattr(derived, "normalized_routes", ()):
            key = (item.device_id or "", item.source_id or item.source_name, item.virtual_router or "")
            normalized_routes.setdefault(key, []).append(item.normalized_destination)
        def ref_text(value):
            if is_backup:
                resolved = resolve(value)
                return str(resolved) if isinstance(resolved, (dict, list)) else resolved
            return (value.name or value.source_id or str(value.value)) if value is not None else None
        def selector_refs(values):
            if config.source_plane == "fmc-backup" and not values:
                return "Unknown"
            return _refs(values)

        def _reconciled_items(records, *, key_fn):
            if config.source_plane != "fmc-backup":
                return [(x, x.source_plane, None) for x in records]
            rows = []
            for x in records:
                row = {"name": _source_name(x), "source_id": x.source_id, "source_plane": x.source_plane,
                       "_item": x, "_reconcile_scope": reconciliation_scope(x)}
                if key_fn is group_reconcile_key:
                    row["_members"] = group_evidence(x)
                else:
                    row["value"] = x.value
                    row["type"] = x.address_type
                    row["fqdn_reference_unverified"] = x.source_attributes.get("fqdn_reference_unverified")
                rows.append(row)
            reconciled = reconcile_named_records(rows, is_fmc_backup=True, key_fn=key_fn)
            return [
                (r["_item"], ", ".join(r["source_planes"]) if r.get("reconciled") else r["source_plane"],
                 r.get("lina_description_evidence"))
                for r in reconciled
            ]

        is_backup = config.source_plane == "fmc-backup"
        resolve = partial(report_ref, name_by_id=reference_names(config, derived=derived)) if is_backup else None
        from ..reference_reporting import policy_parent_names
        parent_names = policy_parent_names(derived) if is_backup else {}

        def policy_parent(policy):
            key = (policy.source_context, policy.domain_id, policy.device_id, policy.source_id)
            return parent_names.get(key) or ref_text(policy.base_policy)

        def backup_policy_rows():
            for row in build_acp_policy_rows(
                config=config, is_fmc_backup=True, ref=resolve, result=result, scope=scope,
                scope_details=scope_details, selector=partial(selector, config=config, ref=resolve),
                source_name=_source_name,
            ):
                yield (
                    row["policy_name"], row["name"], row["rule_id"], row["enabled"], row["position"],
                    row["section"], row["category"], row["action"], row["source_interfaces"], row["destination_interfaces"],
                    row["source_addresses"], row["destination_addresses"], row["source_ports"], row["services"],
                    row["realm_users"] or None, row["users"] or None, row["user_groups"] or None, row["applications"] or None,
                    row["application_filters"] or None, row["inline_application_filters"] or None, row["urls"] or None, row["url_categories"] or None,
                    row["schedule"], row["intrusion_policy"], row["variable_set"], row["file_policy"],
                    row["log_begin"], row["log_end"], row["comments"], row["source_plane"], row["source_context"],
                    row["source_dynamic_objects"] or None, row["destination_dynamic_objects"] or None, row["vlan_tags"] or None,
                    row["source_security_group_tags"] or None, row["destination_security_group_tags"] or None, row["realm"],
                    row["logging"], row["collection_order"], row["policy_id"], row["domain_id"], row["device_id"],
                    row["additional_settings"], str(row["native_rule_id"]) if row.get("native_rule_id") is not None else None,
                    row.get("acl_evidence"), row.get("safe_search"), row.get("safe_search_action"),
                    row.get("use_global_logging"),
                )

        def backup_services():
            services, groups, _ = build_service_sections(
                config, scope_details, lambda item: {}, _source_name, scope, value, True, resolve,
            )
            for row in services:
                yield (row["name"], row["protocol"], row["port"], row["end_port"], row["icmp_type"],
                       row["icmp_code"], row["description"], row["overrides"], None,
                       ", ".join(row.get("source_planes", [row["source_plane"]])),
                       row["source_port"], row["destination_port"])
            for row in groups:
                yield (row["name"], None, None, None, None, None, row["description"], row["overrides"],
                       [*row["members"], *(row["inline_members"] or [])],
                       ", ".join(row.get("source_planes", [row["source_plane"]])), None, None)

        def address_type(item):
            if not is_backup:
                return item.address_type
            kind = classify_address(item).address_kind.value
            return {"ip_host": "IP Host", "ip_subnet": "IP Subnet", "ip_range": "IP Range",
                    "fqdn": "FQDN", "wildcard_fqdn": "Wildcard FQDN",
                    "ip_wildcard": "IP Wildcard", "unknown": "Unknown"}.get(kind, kind)

        reconciled_addrs = _reconciled_items(config.network_addresses, key_fn=address_reconcile_key)
        reconciled_groups = _reconciled_items(
            config.network_groups,
            key_fn=group_reconcile_key,
        )
        if is_backup:
            reconciled_interfaces = build_reconciled_interfaces(
                config, scope_fn=scope,
                scope_details_fn=lambda item: {**scope_details(item), "_excel_device_id": getattr(item, "device_id", None)},
                ref_fn=ref_text, source_name_fn=_source_name,
            )
            interface_records = [row for row in build_ftd_topology_rows(reconciled_interfaces)
                                 if row.get("object_family") != "interface-reference"]
            iface_rows = topology_rows(
                interface_records,
                lambda r: (r.get("name"), r.get("_excel_device_id"), r.get("mode") or r.get("kind"), ", ".join(r.get("ip") or ()),
                           ", ".join(r.get("zone") or ()),
                           ", ".join(r["source_planes"]) if r.get("reconciled") else r.get("source_plane"),
                           r.get("kind"), r.get("parent"), r.get("vlan_id"), r.get("nameif"), r.get("mtu"), r.get("management"),
                           r.get("native_interface_attributes")),
                identity=lambda row: row.get("topology_id"), parent=lambda row: row.get("topology_parent_id"),
                kind=lambda row: row.get("kind"), issues=lambda row: row.get("topology_issues"),
            )
        else:
            def legacy_interface_records():
                for collection, native in ((config.device_interfaces, True), (config.source_interfaces, False)):
                    for item in collection:
                        view = topologies.get((item.device_id or "", item.name))
                        parent = view.parent if view else None
                        zone = item.zone.name if native and item.zone else item.zone
                        values = (_source_name(item), item.device_id, item.interface_type, item.address, zone,
                                  item.source_plane, view.kind if view else None, parent, None)
                        yield {**scope_details(item), "name": values[0], "source_plane": item.source_plane,
                               "kind": values[6], "parent": parent, "_excel_values": values}
                for item in config.interfaces:
                    view = topologies.get((item.source_attributes.get("device_id") or "", item.name))
                    values = (item.name, None, None, item.ip, None, config.source_plane,
                              view.kind if view else None, view.parent if view else None, item.vlan_id)
                    yield {**scope_details(item), "name": item.name, "source_plane": config.source_plane,
                           "kind": values[6], "parent": values[7], "_excel_values": values}

            interface_records = build_ftd_topology_rows(list(legacy_interface_records()))
            iface_rows = topology_rows(
                (row for row in interface_records if "_excel_values" in row), lambda row: row["_excel_values"],
                identity=lambda row: row.get("topology_id"), parent=lambda row: row.get("topology_parent_id"),
                kind=lambda row: row.get("kind"), issues=lambda row: row.get("topology_issues"),
            )

        rows = {
            "Addresses": ((_source_name(x), x.source_id, address_type(x), x.value, x.description, x.address_family or (classify_address(x).literal_ip_family if is_backup else None),
                x.fqdn_lookup_type, x.override_metadata, plane,
                fqdn_evidence(x, getattr(derived, "fqdn_evidence", {})), evidence,
                fqdn_cli_candidate(x, getattr(derived, "fqdn_candidates", {}))) for x, plane, evidence in reconciled_addrs),
            "Address Groups": ((_source_name(x), _refs(x.members), _refs(x.literal_members), x.description,
                x.override_metadata, plane, evidence) for x, plane, evidence in reconciled_groups),
            "Services": (backup_services() if is_backup else chain(((_source_name(x), x.protocol, x.port if x.port is not None else x.ports, x.end_port, x.icmp_type, x.icmp_code,
                x.description, x.override_metadata, None, x.source_plane, x.source_attributes.get("source_port"), x.source_attributes.get("destination_port")) for x in config.protocol_port_objects), ((_source_name(x), None, None, None, None, None, x.description, x.override_metadata,
                             _refs(x.members), x.source_plane, None, None) for x in config.port_object_groups))),
        "Zones": ((_source_name(x), _refs(x.interfaces), x.source_plane,
                   *([x.zone_type] if is_backup else [])) for x in config.security_zones),
            "Interfaces": iface_rows,
            "Routes": chain(((_source_name(x), x.source_attributes.get("device_name") or x.device_id, x.virtual_router or (x.virtual_router_ref.name if x.virtual_router_ref else None),
                 ref_text(x.interface),
                 ", ".join(filter(None, (ref_text(ref) for ref in x.selected_networks))) if x.selected_networks else ref_text(x.destination),
                 ref_text(x.gateway), ref_text(x.sla_monitor), x.route_tracking, x.tunneled, x.source_plane,
                 x.address_family or x.source_attributes.get("collection_address_family"), None,
                 ", ".join(filter(None, normalized_routes.get((x.device_id or "", x.source_id or x.name,
                     x.virtual_router or ""), []))), None, x.metric) for x in config.routes), ((route.name, None, None, route.interface, route.destination, route.gateway, None, route.source_attributes.get("track_id"), route.source_attributes.get("tunneled"),
                    route.source_attributes.get("source_plane", config.source_plane), route.address_family, route.mask,
                    ", ".join(filter(None, normalized_routes.get(("", route.name, ""), []))), route.administrative_distance, None) for route in config.static_routes)),
            "Access Control Policies": ((_source_name(policy), policy.source_id, policy.description, policy.inherit,
                policy_parent(policy), ref_text(policy.default_action), ref_text(policy.prefilter_policy),
                ref_text(policy.network_analysis_policy), ref_text(policy.decryption_policy), ref_text(policy.dns_policy),
                ref_text(policy.identity_policy), policy.logging_settings if is_backup else (json.dumps(policy.logging_settings, sort_keys=True) if policy.logging_settings is not None else None),
                policy.source_plane, policy.source_attributes.get("default_settings"),
                policy.raw_extra.get("native_policy_settings")) for policy in config.access_control_policies),
            "Access Control Rules": (backup_policy_rows() if is_backup else ((rule.policy_name, _source_name(rule), rule.source_id, rule.enabled, rule.position,
                rule.section, rule.category, rule.action, selector_refs(rule.source_zones), selector_refs(rule.destination_zones),
                selector_refs(rule.source_networks), selector_refs(rule.destination_networks), selector_refs(rule.source_ports),
                selector_refs(rule.destination_ports), _refs(rule.realm_users), _refs(rule.users), _refs(rule.user_groups),
                _refs(rule.applications), _refs(rule.application_filters), _refs(rule.inline_application_filters),
                _text(rule.urls), _refs(rule.url_categories), _refs([rule.time_range] if rule.time_range else None),
                _refs([rule.intrusion_policy] if rule.intrusion_policy else None),
                _refs([rule.variable_set] if rule.variable_set else None), _refs([rule.file_policy] if rule.file_policy else None),
                rule.log_begin, rule.log_end, rule.comments, rule.source_plane, rule.source_context,
                json.dumps(_refs(rule.source_dynamic_objects), default=str) if rule.source_dynamic_objects is not None else None,
                json.dumps(_refs(rule.destination_dynamic_objects), default=str) if rule.destination_dynamic_objects is not None else None,
                json.dumps(_refs(rule.vlan_tags), default=str) if rule.vlan_tags is not None else None,
                json.dumps(_refs(rule.source_security_group_tags), default=str) if rule.source_security_group_tags is not None else None,
                json.dumps(_refs(rule.destination_security_group_tags), default=str) if rule.destination_security_group_tags is not None else None,
                json.dumps(_ra_ref(rule.realm), default=str) if rule.realm is not None else None,
                json.dumps(rule.logging, default=str) if rule.logging is not None else None,
                rule.collection_order, rule.policy_id, rule.domain_id, rule.device_id,
                json.dumps(rule.raw_extra, default=str),
                str(rule.source_attributes["native_rule_id"]) if "native_rule_id" in rule.source_attributes else None,
                getattr(derived, "acl_evidence", {}).get(rule.source_attributes.get("native_rule_id")))
                for policy in config.access_control_policies for rule in (policy.rules or []))),
            "Object Overrides": ((_source_name(item), item.source_id, ref_text(item.parent), ref_text(item.target),
                item.address_type, item.value, item.domain_id, item.source_plane, item.raw_extra)
                for item in config.network_address_overrides),
            "DHCP": chain((("Server", _source_name(item), item.source_id, item.device_id or item.source_attributes.get("device_name"),
                ref_text(item.interface), item.raw_extra if is_backup else json.dumps(item.raw_extra, default=str), None, item.source_plane)
                for item in config.dhcp_servers), (("Relay", _source_name(item), item.source_id, item.device_id or item.source_attributes.get("device_name"),
                    None, None, (relay_data if is_backup else json.dumps(relay_data, default=str)),
                    item.source_plane) for item in config.dhcp_relay_settings
                    for relay_data in (item.model_dump(exclude_none=True, exclude={"name", "source_id", "source_plane",
                        "source_context", "domain_id", "device_id", "explicit_fields", "source_attributes", "raw_extra"}),))),
            "NAT Rules": (_nat_row(policy, rule, section, kind)
                for policy in config.nat_policies
                for section, kind, rules in (("BEFORE_AUTO", "manual", policy.manual_rules_before_auto),
                    ("AUTO", "auto", policy.auto_rules), ("AFTER_AUTO", "manual", policy.manual_rules_after_auto),
                    (None, "manual", policy.unclassified_manual_rules), (None, "manual", policy.rules))
                for rule in (rules or [])),
            "Inspection Policies": _inspection_rows(config, getattr(derived, "source_plane_completeness", None), parent_names),
            "RA VPN Policies": ((_source_name(x), x.source_id, _ra_refs(x.target_devices), _ra_refs(x.access_interfaces),
                _ra_refs(x.certificates), _ra_refs(x.certificate_maps), x.certificate_map_settings, _ra_refs(x.connection_profiles),
                _ra_refs(x.group_policies), _ra_refs(x.address_pools), _ra_refs(x.realms), x.ssl_tls_settings,
                x.dtls_settings, x.session_settings, x.raw_extra) for x in config.ra_vpn_policies),
            "RA VPN Connection Profiles": ((x.parent_policy_name, _source_name(x), x.source_id, x.alias, x.group_url,
                x.enabled, x.authentication_method, _ra_ref(x.realm), _ra_ref(x.authentication_server),
                _ra_ref(x.authorization), _ra_ref(x.accounting_server), _ra_ref(x.default_group_policy),
                _ra_refs(x.address_pools), x.address_assignment, _ra_refs(x.certificates), _ra_refs(x.certificate_maps),
                x.connection_settings, x.raw_extra) for x in config.ra_vpn_connection_profiles),
            "Group Policies": ((_source_name(x), x.source_id, x.vpn_access, x.protocols, x.connection_settings,
                x.dns_servers, x.wins_servers, x.domain_name, _ra_ref(x.realm), _ra_ref(x.aaa_server_group),
                _ra_refs(x.address_pools), x.split_tunnel_policy, _ra_refs(x.split_tunnel_networks), _ra_ref(x.split_tunnel_acl), x.split_dns,
                _ra_refs(x.secure_client), x.session_settings, x.simultaneous_logins, x.raw_extra)
                for x in config.group_policies),
            "VPN Address Pools": ((_source_name(x), x.source_id, x.address_family, x.start_address, x.end_address,
                x.source_representation, x.address_reuse_delay, x.override_metadata, x.raw_extra)
                for x in config.address_pools),
            "RA Certificates": ((_source_name(x), x.source_id, x.certificate_type, x.issuer, x.subject,
                x.validity, x.certificate_metadata, x.private_key_present, x.raw_extra) for x in config.certificates),
            "RA Certificate Maps": ((_source_name(x), x.source_id, x.conditions, _ra_ref(x.connection_profile),
                _ra_ref(x.group_policy), x.raw_extra) for x in config.certificate_maps),
            "RA Secure Client": ((_source_name(x), x.source_id, _refs(x.packages), _refs(x.profiles), x.raw_extra)
                for x in config.secure_client_settings),
            "RA IPsec Settings": ((x.source_attributes.get("parent_policy_id"),
                x.source_attributes.get("parent_policy_name"), _source_name(x), x.ikev2_settings, x.ipsec_settings,
                x.nat_keepalive, x.raw_extra) for x in config.ra_vpn_ipsec_settings),
            "RA Address Assignment": ((x.source_attributes.get("parent_policy_id"),
                x.source_attributes.get("parent_policy_name"), _source_name(x), _refs(x.address_pools),
                x.assignment_method, x.reuse_delay, x.use_dhcp, x.use_authorization_server_for_ipv4,
                x.use_authorization_server_for_ipv6, x.use_internal_address_pool_for_ipv4,
                x.use_internal_address_pool_for_ipv6, x.raw_extra)
                for x in config.ra_vpn_address_assignment_settings),
        }
        if is_backup:
            from ..system_reporting import (interface_setting_rows, protocol_inspection_rows, routing_setting_rows,
                                            system_configuration_rows)

            def projection_rows(project, keys):
                for row in project(config):
                    yield tuple(row.get(key) for key in keys)

            for sheet, project, keys in (
                ("FMC System Settings", system_configuration_rows,
                 ("category", "setting", "value", "qualifier", "unit", "scope", "status", "source_plane", "source_refs")),
                ("FMC Protocol Inspection", protocol_inspection_rows,
                 ("kind", "policy", "class_name", "protocol", "variant", "match", "match_mode", "target",
                  "binding_scope", "interface", "acl_ordinal", "source_line", "status", "parameter", "value")),
                ("FMC Interface Settings", interface_setting_rows,
                 ("interface", "setting", "value", "status", "source_refs")),
                ("FMC Routing Settings", routing_setting_rows,
                 ("kind", "context", "statement", "source_line", "status")),
            ):
                rows[sheet] = projection_rows(project, keys)
        native_collections = ("network_addresses", "network_groups", "protocol_port_objects", "port_object_groups",
            "security_zones", "device_interfaces", "source_interfaces", "routes", "access_control_policies",
            "applications", "network_address_overrides", "access_control_default_actions",
            "access_control_logging_settings", "security_intelligence_policies", "identity_policies", "access_policy_inheritance_settings",
            "policy_assignments", "variable_sets", "url_categories", "vlan_objects", "time_ranges",
            "intrusion_policies", "intrusion_rule_groups", "intrusion_rule_behaviors", "intrusion_rule_overrides",
            "fmc_user_roles", "fmc_users", "dhcp_servers", "dhcp_relay_settings", "realms",
            "realm_user_groups", "realm_users", "local_realm_users", "s2s_vpn_topologies", "s2s_vpn_endpoints",
            "ike_policies", "ipsec_proposals", "ra_vpn_policies", "ra_vpn_connection_profiles",
            "virtual_routers", "sla_monitors", "ecmp_zones", "policy_based_routes", "certificates",
            "certificate_maps", "certificate_enrollments", "address_pools", "group_policies",
            "s2s_ike_settings", "s2s_ipsec_settings", "s2s_advanced_settings", "ra_vpn_ipsec_settings",
            "ldap_attribute_maps", "ra_vpn_load_balance_settings", "ra_vpn_address_assignment_settings",
            "secure_client_settings", "ra_vpn_ipsec_crypto_maps", "prefilter_policies", "prefilter_rules",
            "prefilter_default_actions", "network_analysis_policies", "inspector_configs",
            "inspector_override_configs", "native_resources", "dns_policies", "file_policies", "decryption_policies")
        sheet_order = BACKUP_SHEET_ORDER if is_backup else SHEET_ORDER
        for name in sheet_order:
            if profile is ExcelExportProfile.FAST and name == "Source Inventory":
                continue
            # Inspect only one configuration worksheet at a time. Evidence sheets
            # keep their stable schemas for traceability and acceptance checks.
            if is_backup and name in rows:
                headers = SHEET_HEADERS[name] + BACKUP_COLUMNS.get(name, ())
                prepared = prepare_report_columns(headers, rows[name], BACKUP_REQUIRED_COLUMNS.get(name, ()))
                if prepared is None:
                    continue
                indices, records = prepared
                sheet = workbook.create_sheet(name)
                if name == "Access Control Rules":
                    evidence = tuple(i for i in indices if headers[i] in ACP_EVIDENCE_COLUMNS)
                    order_index = headers.index("Collection Order")
                    position_index = headers.index("Position")
                    # A duplicate order can be reconstructed from Position.
                    if all(row[order_index] == row[position_index] for row in records):
                        evidence = tuple(i for i in evidence if i != order_index)
                    if evidence:
                        identity = tuple(headers.index(key) for key in ("Policy", "Rule", "Position", "Rule ID"))
                        detail = workbook.create_sheet("Access Control Rule Evidence")
                        append_report_row(detail, tuple(headers[i] for i in (*identity, *evidence)))
                        for row in records:
                            append_report_row(detail, tuple(_text(row[i]) for i in (*identity, *evidence)))
                    indices = tuple(i for i in indices if headers[i] not in ACP_EVIDENCE_COLUMNS)
                order = BACKUP_COLUMN_ORDER.get(name, ())
                indices = tuple(sorted(indices, key=lambda i: order.index(headers[i]) if headers[i] in order else len(order) + i))
                append_report_row(sheet, tuple(headers[i] for i in indices))
                for row in records:
                    append_report_row(sheet, tuple(_text(row[i]) for i in indices),
                                      topology=getattr(row, "topology", None))
                del records, prepared
                continue
            if name == "Archived Objects" and config.snapshot_inventory is None:
                continue
            if name == "VPN Source Evidence":
                from ..vpn_reporting import archived_s2s_rows

                evidence = list(archived_s2s_rows(config))
                if not evidence:
                    continue
            if name == "Intrusion Rule States" and not any(
                item.source_attributes.get("resource_type") == "IntrusionPDL"
                and item.raw_extra.get("rule_states", {}).get("entries") for item in config.native_resources
            ):
                continue
            sheet = workbook.create_sheet(name)
            if name == "Summary":
                continue
            if name == "Intrusion Rule States":
                from ..fmc.backup.intrusion_rule_evidence import intrusion_rule_state_rows

                append_report_row(sheet, SHEET_HEADERS[name])
                for row in intrusion_rule_state_rows(config):
                    append_report_row(sheet, tuple(_text(value) for value in row))
                continue
            if name == "VPN Source Evidence":
                append_report_row(sheet, SHEET_HEADERS[name])
                for row in evidence:
                    append_report_row(sheet, tuple(_text(value) for value in row))
            elif name == "Source Inventory":
                append_report_row(sheet, SHEET_HEADERS[name])
                for item in inventory_items:
                    attrs = item.source_attributes
                    append_report_row(sheet, tuple(_text(value) for value in (
                        item.source_path, item.name, item.source_id, item.source_record_id, item.source_type,
                        item.source_context, attrs.get("domain_id"), attrs.get("device_id"),
                        attrs.get("device_name"), attrs.get("virtual_router_id"), attrs.get("virtual_router_name"),
                        attrs.get("parent_policy_id") or attrs.get("policy_id"),
                        attrs.get("parent_policy_name") or attrs.get("policy_name"),
                        item.status.value, item.requires_manual_review, attrs.get("explicit_fields"),
                    )))
            elif name == "Collection Coverage":
                append_report_row(sheet, SHEET_HEADERS[name])
                if not config.collection_metadata.provided:
                    append_report_row(sheet, ("Collection metadata", "NOT_PROVIDED", None, None, None))
                for part in config.collection_metadata.parts:
                    append_report_row(sheet, (part.name, part.status, part.complete, part.count, part.failure_reason))
            elif name == "Derived Coverage":
                append_report_row(sheet, SHEET_HEADERS[name])
                completeness = getattr(derived, "source_plane_completeness", {})
                for family, status in completeness.items():
                    if not family.startswith("collection:"):
                        append_report_row(sheet, (family, status))
            elif name == "Unresolved References":
                append_report_row(sheet, SHEET_HEADERS[name])
                for row in reference_findings(getattr(derived, "unresolved_references", ())):
                    append_report_row(sheet, tuple(_text(row.get(key)) for key in (
                        "source_kind", "source_name", "source_id", "source_field", "reference", "expected_kinds",
                        "status", "resolution_label", "resolution_reason", "domain_id", "device_id", "scope",
                        "source_context", "source_evidence")))
            elif name == "Source Evidence":
                append_report_row(sheet, SHEET_HEADERS[name])
                for item in config.unsupported_evidence:
                    safe = sanitize_source_attributes(item)
                    append_report_row(sheet, tuple(_text(value) for value in (
                        safe.get("source_path"), safe.get("reason"), safe.get("source_name"), safe.get("source_id"),
                        safe.get("source_plane", config.source_plane), safe.get("source_context"),
                        safe.get("domain_id"), safe.get("device_id"), safe.get("line_start"), safe.get("line_end"),
                        safe.get("raw", safe),
                    )))
            elif name == "Archived Objects":
                from ..snapshot_reporting import snapshot_object_rows

                append_report_row(sheet, SHEET_HEADERS[name])
                keys = ("record_kind", "name", "type", "definition_type", "source_id", "parent_id", "target_id",
                        "position", "value", "member_count", "status", "group_status", "source_plane", "scope", "details")
                for row in snapshot_object_rows(config, getattr(derived, "snapshot_group_graph", None)):
                    append_report_row(sheet, tuple(_text(row.get(key)) for key in keys))
            elif name == "CLI Source Evidence":
                append_report_row(sheet, SHEET_HEADERS[name])
                for row in _cli_source_rows(config, derived):
                    append_report_row(sheet, tuple(_text(value) for value in row))
            elif name == "Config Findings":
                append_report_row(sheet, SHEET_HEADERS[name])
                for item in result.validation.issues:
                    append_report_row(sheet, (item.severity, item.category, item.source_object,
                        item.source_context or item.domain_id or item.device_id, item.message, item.source_plane,
                        item.source_id, item.source_context, item.domain_id, item.device_id))
            elif name == "Native Sources":
                append_report_row(sheet, SHEET_HEADERS[name])
                if catalog := config.source_metadata.get("application_catalog_evidence"):
                    append_report_row(sheet, tuple(_text(value) for value in (
                        "application_catalog_evidence", None, None, config.source_metadata.get("revision"),
                        {"source_plane": "fmc-backup"}, catalog)))
                if device_info := config.source_metadata.get("auxiliary_device_evidence"):
                    append_report_row(sheet, tuple(_text(value) for value in (
                        "auxiliary_device_evidence", None, None, config.source_metadata.get("revision"),
                        {"source_plane": "fmc-backup", "source_table": "raw_data"}, device_info)))
                manager = config.source_metadata.get("manager_configuration_evidence", {})
                for table, evidence in manager.get("tables", {}).items():
                    for record in evidence["records"]:
                        append_report_row(sheet, tuple(_text(value) for value in (
                            "manager_" + table, record.get("name"),
                            record.get("uuid") or record.get("realm_id") or record.get("netmap_num") or record.get("id"),
                            manager.get("scope"), {"source_plane": "fmc-backup-manager"}, record)))
                for kind in ("group_memberships", "file_type_memberships"):
                    for record in manager.get("file_catalog_links", {}).get(kind, ()):
                        append_report_row(sheet, tuple(_text(value) for value in (
                            "manager_file_" + kind, record.get("group_name"), record.get("file_rule_id") or record.get("rule_id"),
                            manager.get("scope"), {"source_plane": "fmc-backup-manager"}, record)))
                for candidate in config.source_metadata.get("identity_sql_evidence", {}).get("realm_candidates", []):
                    append_report_row(sheet, tuple(_text(value) for value in (
                        "manager_realm_candidate", None, candidate.get("sql_realm_id"),
                        "MANAGER_BACKUP_UNVERIFIED_FOR_REVISION", {"source_plane": "fmc-backup-manager"}, candidate)))
                archived = config.archived_device_evidence
                for record in archived.ha_records if archived else ():
                    projected = record.model_dump(mode="python", exclude_unset=True)
                    append_report_row(sheet, tuple(_text(cell) for cell in (
                        "archived_ha_evidence", record.name, record.source_id,
                        "fmc-backup", projected, None)))
                for record in archived.domain_records if archived else ():
                    projected = record.model_dump(mode="python", exclude_unset=True)
                    append_report_row(sheet, tuple(_text(cell) for cell in (
                        "archived_domain_evidence", record.name, record.source_id,
                        "fmc-backup", projected, None)))
                for record in config.policy_map_reference_candidates:
                    append_report_row(sheet, tuple(_text(value) for value in (
                        "policy_map_reference_candidate", None, record.policy_uuid,
                        "fmc-backup", None, record.model_dump(mode="python", exclude_unset=True))))
                for setting in config.management_settings:
                    attrs = setting.source_attributes
                    if attrs.get("source_plane") == "fmc-backup":
                        append_report_row(sheet, ("management_settings", setting.name, attrs.get("source_id"),
                                                  attrs.get("source_context"), setting.setting, _text(setting.values)))
                for collection in native_collections:
                    for item in getattr(config, collection):
                        details = item.raw_extra
                        if item.source_attributes.get("resource_type") == "IntrusionPDL" and "rule_states" in details:
                            details = {**details, "rule_states": {
                                **{key: value for key, value in details["rule_states"].items() if key != "entries"},
                                "evidence_sheet": "Intrusion Rule States",
                            }}
                        if (collection == "native_resources"
                                and (graph := getattr(derived, "url_group_graph", {}).get(id(item))) is not None):
                            details = {**details, "url_group_resolution": graph}
                        if item.source_plane == "fmc-backup-vms" and hasattr(derived, "snapshot_group_graph"):
                            from ..snapshot_reporting import snapshot_group_bindings

                            if groups := snapshot_group_bindings(details, derived.snapshot_group_graph):
                                details = {**details, "group_resolution": groups}
                        append_report_row(sheet, tuple(_text(value) for value in (
                            collection, _source_name(item), item.source_id, item.source_context,
                            without_internal_source_provenance({
                                "source_attributes": sanitize_source_attributes(item.source_attributes)
                            })["source_attributes"],
                            without_internal_source_provenance(sanitize_source_attributes(details)))))
            else:
                headers = SHEET_HEADERS[name]
                if config.source_plane == "fmc-backup":
                    headers += BACKUP_COLUMNS.get(name, ())
                append_report_row(sheet, headers)
                for row in rows[name]:
                    topology = getattr(row, "topology", None)
                    if config.source_plane != "fmc-backup" and name in BACKUP_COLUMNS:
                        row = row[:len(headers)]
                    append_report_row(sheet, tuple(_text(value) for value in row), topology=topology)
        if config.source_plane == "fmc-backup" and derived and derived.resolved_references:
            sheet = workbook.create_sheet("Resolved References")
            columns = ("target_name", "target_id", "kind", "owner", "owner_id", "field", "source_plane",
                       "source_context", "domain_id", "device_id", "target_definition_complete")
            append_report_row(sheet, tuple(key.replace("_", " ").title() for key in columns))
            for edge in derived.resolved_references:
                append_report_row(sheet, tuple(_text(edge.get(key)) for key in columns))
        if profile is ExcelExportProfile.FULL and config.source_plane == "fmc-backup" and (fields := config.field_accounting):
            sheet = workbook.create_sheet("Extraction Coverage")
            append_report_row(sheet, ("Field", "Extraction", "Verification", "Count", "Source Plane", "Target"))
            for field in fields:
                append_report_row(sheet, (field.name, field.status, field.verification, field.count,
                                          field.source_plane, field.target))
        if profile is ExcelExportProfile.FULL and config.source_plane == "fmc-backup":
            from ..diagnostics import fmc_coverage_rows, fmc_inventory_rows
            from fwmigrate.source_reporting.diagnostic_excel import write_diagnostic_coverage

            write_diagnostic_coverage(workbook, fmc_coverage_rows(config))
            sheet = workbook.create_sheet("Diagnostic Inventory")
            keys = ("source_path", "name", "extraction_status", "source_record_id", "source_id", "source_type",
                    "source_context", "source_plane", "measurement_unit", "verification", "applicability", "source_attributes")
            append_report_row(sheet, tuple(key.replace("_", " ").title() for key in keys))
            for row in fmc_inventory_rows(config, inventory_items, derived):
                public_row = without_internal_source_provenance(row)
                append_report_row(sheet, tuple(_text(public_row.get(key)) for key in keys))
        elif profile is ExcelExportProfile.FULL:
            from fwmigrate.extraction.diagnostics import inventory_coverage_rows, inventory_diagnostic_rows
            from fwmigrate.source_reporting.diagnostic_excel import write_diagnostic_coverage, write_diagnostic_inventory

            def diagnostic_rows():
                return inventory_diagnostic_rows(item.model_dump(mode="json", exclude={"commands", "children", "source_attributes"})
                                                 for item in inventory_items)

            write_diagnostic_coverage(workbook, inventory_coverage_rows(diagnostic_rows()))
            write_diagnostic_inventory(workbook, diagnostic_rows())
        ca_rows = list(external_ca_rows(config)) if is_backup else []
        if is_backup:
            from ..policy_reporting import access_logging_rows

            logging_rows = list(access_logging_rows(config))
            if logging_rows:
                keys = ("policy", "policy_id", "severity", "use_platform_syslog", "syslogServer",
                        "syslogServer_status", "syslogServer_host", "file_logging", "ips_logging",
                        "fileMalware.syslogServer", "fileMalware.syslogServer_status", "fileMalware.syslogServer_host",
                        "ipsPolicy.syslogServer", "ipsPolicy.syslogServer_status", "ipsPolicy.syslogServer_host",
                        "source_plane", "scope")
                sheet = workbook.create_sheet("FMC Access Logging")
                append_report_row(sheet, keys)
                for row in logging_rows:
                    append_report_row(sheet, tuple(_text(row.get(key)) for key in keys))
        if ca_rows:
            sheet = workbook.create_sheet("External CA Metadata")
            append_report_row(sheet, ("Name", "ID", "Validity Start", "Validity End", "Signature Algorithm", "CA Status", "Source Plane"))
            for row in ca_rows:
                append_report_row(sheet, tuple(_text(row[key]) for key in (
                    "name", "source_id", "valid_start_date", "valid_end_date", "signature_algorithm",
                    "is_cert_authority", "source_plane")))
        if config.source_plane == "fmc-backup":
            from ..fmc.backup.collection_evidence import archived_collection_parts

            collection_status = collection_status or "PARTIAL"
            collection_parts = (*archived_collection_parts(config), *(collection_parts or ()))
        write_collection_evidence(workbook, collection_status, collection_parts or (), collection_warnings or ())
        collection_provided = config.collection_metadata.provided
        scopes = sorted({f"{key}: {item.source_attributes[key]}" for item in inventory_items
                         for key in ("domain_id", "device_id", "parent_policy_id", "policy_id")
                         if item.source_attributes.get(key) is not None})
        resolved_views = build_fmc_resolved_views(result) if config.source_plane == "fmc-rest-bundle" else {}
        dims = resolved_views.get("completeness_dimensions", {})
        acct = resolved_views.get("extraction_accounting", {})
        write_findings_summary(workbook, ((issue.severity, issue.category, issue.source_context or issue.domain_id or issue.device_id, issue.message) for issue in result.validation.issues))
        identity = config.device_identity_evidence
        managed_source = config.source_plane in {"fmc-backup", "fmc-rest-bundle"}
        write_report_summary(
            workbook["Summary"], title="Cisco FTD Configuration Report", profile=profile.value.upper(), engineer_layout=True,
            metadata=(("Hostname", config.source_metadata.get("hostname") or config.source_metadata.get("device_name")),
                      ("Serial Number", identity.serial_number if managed_source and identity else getattr(config, "serial_number", None)),
                      ("FTD Version", identity.firmware if managed_source and identity else config.version),
                      ("FMC Version", resolved_views.get("fmc_version") if config.source_plane == "fmc-rest-bundle" else config.source_metadata.get("fmc_version") if config.source_plane == "fmc-backup" else None),
                      ("Management IP", identity.management_ip if identity else None),
                      ("Device Model", identity.model if identity else None),
                      ("Configured HA Role", identity.ha_role if identity else None),
                      ("Identity Evidence", identity.status if identity else None),
                      ("Domain", resolved_views.get("domain_name")),
                      ("Scopes", "\n".join(scopes) or None), ("Source File", source_name),
                      ("Input Source", config.input_source_type), ("Source Plane", config.source_plane),
                      *((("Configuration State", "ARCHIVED_UNVERIFIED"), ("Device Applicability", "UNVERIFIED"))
                        if config.source_plane == "fmc-backup" else ())),
            validation=(("Errors", sum(issue.severity == "error" for issue in result.validation.issues)),
                        ("Warnings", sum(issue.severity == "warning" for issue in result.validation.issues)),
                        ("Unresolved References", len(derived.unresolved_references) if derived is not None else None),
                        ("Validation Issues", len(result.validation.issues))),
            inventory=((name, workbook[name]._report_row_count - 1, name) for name in workbook.sheetnames
                       if name in rows or name in {"Archived Objects", "CLI Source Evidence", "Native Sources", "Source Evidence",
                                                    "Access Control Rule Evidence", "Extraction Coverage", "Resolved References", "External CA Metadata",
                                                    "Intrusion Rule States"}),
            coverage=(*collection_summary(collection_status),
                      ("Native Collection Status" if collection_status is not None else "Collection Status",
                       config.collection_metadata.status if collection_provided else "NOT_PROVIDED"),
                      ("Collection Parts", len(config.collection_metadata.parts) if collection_provided else None),
                      ("Incomplete Collection Parts", sum(not part.complete for part in config.collection_metadata.parts)
                       if collection_provided else None),
                      ("Unsupported Source Evidence", len(config.unsupported_evidence)),
                      *((("Extraction Completeness", dims.get("extraction_completeness"), "Completeness Dimensions"),
                         ("Device Applicability", dims.get("device_applicability"), "Completeness Dimensions"),
                         ("Configuration State", dims.get("configuration_state"), "Completeness Dimensions"),
                         ("Source Records", acct.get("source_count"), "Extraction Accounting"),
                         ("Extracted Records", acct.get("extracted_count"), "Extraction Accounting"),
                         ("Unsupported Records", acct.get("unsupported_count"), "Extraction Accounting"))
                        if dims else ()),
                      *((f"Coverage: {status}", count, "Derived Coverage") for status, count in Counter(
                          status for family, status in getattr(derived, "source_plane_completeness", {}).items()
                          if not family.startswith("collection:")).items()),
                      ("Export Limitations", "FAST omits Source Inventory and Extraction Coverage; collection and derived coverage remain available." if profile is ExcelExportProfile.FAST else "FULL includes all available source inventory and coverage.")),
        )
        finish_report_workbook(workbook)
        if hasattr(output, "write"):
            save_report_workbook(workbook, output)
            return output
        path = Path(output)
        save_report_workbook(workbook, path)
        return path


__all__ = ["export_ftd_excel"]
