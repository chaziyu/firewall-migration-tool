from __future__ import annotations

from .coverage import (
    RESOURCE_SECTIONS,
    SI_RESOURCES,
    TYPED_SECTIONS,
    _coverage,
    _section_counts,
)
from .shared import _typed_rows


def _backup_detail_rows(config, section, derived=None):
    if config.source_plane == "fmc-backup" and section == "access_control_logging_settings":
        from ..policy_reporting import access_logging_rows

        return [{**evidence, **row} for evidence, row in zip(
            _typed_rows(config, section), access_logging_rows(config), strict=True)]
    if section in {"fmc_system_configuration", "fmc_protocol_inspection", "fmc_interface_settings", "fmc_routing_settings"}:
        from ..system_reporting import (interface_setting_rows, protocol_inspection_rows, routing_setting_rows,
                                        system_configuration_rows)

        project = {"fmc_system_configuration": system_configuration_rows,
                   "fmc_protocol_inspection": protocol_inspection_rows,
                   "fmc_interface_settings": interface_setting_rows, "fmc_routing_settings": routing_setting_rows}[section]
        return list(project(config))
    if section == "archived_object_evidence":
        from ..snapshot_reporting import snapshot_object_rows

        return list(snapshot_object_rows(config, getattr(derived, "snapshot_group_graph", None)))
    if section in TYPED_SECTIONS:
        rows = list(_typed_rows(config, section))
        if config.source_plane == "fmc-backup" and derived is not None:
            parent_names = {}
            default_references = {}
            if section == "access_control_policies":
                from ..reference_reporting import policy_default_references

                default_references = policy_default_references(derived)
            if section in {"intrusion_policies", "network_analysis_policies"}:
                from ..reference_reporting import policy_parent_names

                parent_names = policy_parent_names(derived)
            for row in rows:
                if default_references:
                    details = row["details"]
                    key = (row["scope"], details.get("domain_id"), details.get("device_id"), row["source_id"])
                    if key in default_references:
                        details["advanced_inspection_references"] = default_references[key]
                if parent_names:
                    details = row["details"]
                    key = (row["scope"], details.get("domain_id"), details.get("device_id"), row["source_id"])
                    if key in parent_names:
                        row["base_policy"] = parent_names[key]
                if section in {
                    "access_control_policies",
                    "prefilter_policies",
                    "prefilter_rules",
                }:
                    attrs = row["details"].get("source_attributes", {})
                    identifier = (
                        attrs.get("default_settings", {}).get("native_rule_id")
                        if section == "access_control_policies"
                        else attrs.get(
                            "default_rule_id"
                            if section == "prefilter_policies"
                            else "native_rule_id"
                        )
                    )
                    if identifier in derived.acl_evidence:
                        row["details"]["acl_evidence"] = derived.acl_evidence[
                            identifier
                        ]
                indices = derived.backup_reference_index.get(
                    (row["scope"], row["source_id"]), ()
                )
                if indices:
                    row["referenced_by"] = [
                        {
                            key: derived.resolved_references[index].get(key)
                            for key in (
                                "owner",
                                "owner_id",
                                "owner_section",
                                "field",
                                "source_plane",
                                "source_context",
                                "domain_id",
                                "device_id",
                            )
                        }
                        for index in indices
                    ]
        return rows
    if section == "fmc_coverage":
        return list(_coverage(config, _section_counts(config)))
    if section == "system_settings":
        rows = [
            {
                "name": item.name,
                "setting": item.setting,
                "values": item.values,
                "source_plane": item.source_attributes.get(
                    "source_plane", config.source_plane
                ),
                "source_attributes": item.source_attributes,
            }
            for item in config.management_settings
        ]
        policy = getattr(derived, "policy_map_evidence", {})
        bindings = {row["line"]: row for row in getattr(derived, "acl_bindings", ())}
        for row in rows:
            line = row["source_attributes"].get("source_line_number")
            if line in policy and row["source_plane"] == "fmc-backup-lina":
                row["policy_map_evidence"] = policy[line]
            if line in bindings and row["source_plane"] == "fmc-backup-lina":
                row["acl_binding_evidence"] = bindings[line]
        return rows
    if section == "archived_acl_evidence":
        from ..snapshot_reporting import snapshot_group_bindings

        acl = getattr(derived, "acl_evidence", {})
        metadata = config.source_metadata
        return [
            {
                **row,
                "status": acl.get(row.get("rule_id"), {}).get("status", "NO_RULE_ID"),
            }
            for row in sorted(
                (
                    *metadata.get("lina_acl_rows", ()),
                    *metadata.get("lina_acl_unidentified", ()),
                ),
                key=lambda r: r["line"],
            )
        ] + [
            {
                "kind": item.source_attributes.get("native_type"),
                "rule_id": item.source_id,
                "name": item.name,
                "status": "VMS EVIDENCE",
                "native_action_code": item.raw_extra.get("native_action_code"),
                "enabled": item.raw_extra.get("enabled"),
                "source_plane": item.source_plane,
                "source_context": item.source_context,
                "details": item.raw_extra,
                "group_resolution": snapshot_group_bindings(
                    item.raw_extra, getattr(derived, "snapshot_group_graph", None)),
                "source_attributes": item.source_attributes,
            }
            for item in config.native_resources
            if item.source_attributes.get("resource_type") == "VMSAccessControlRule"
        ] + [
            {
                "kind": "FMC FirewallRule",
                "rule_id": item.source_id,
                "name": item.name,
                "status": "UNASSIGNED",
                "action": item.raw_extra["rule"].get("action"),
                "enabled": item.raw_extra["rule"].get("enabled"),
                "source_plane": item.source_plane,
                "source_context": item.source_context,
                "details": item.raw_extra,
                "source_attributes": item.source_attributes,
            }
            for item in config.native_resources
            if item.source_attributes.get("resource_type") == "UnassignedFirewallRule"
        ]
    if config.source_plane != "fmc-backup":
        if section == "security_intelligence":
            return [
                {
                    "name": item.name,
                    "source_id": item.source_id,
                    "source_plane": item.source_plane,
                    "type": item.source_attributes["resource_type"],
                    "details": item.raw_extra,
                }
                for item in config.native_resources
                if item.source_attributes.get("resource_type") in SI_RESOURCES
            ]
        return []
    if section == "inspection_policies":
        prefilter_rules = {}
        for rule in config.prefilter_rules:
            parent = rule.source_attributes.get("parent_policy_id")
            if parent:
                prefilter_rules.setdefault(parent, []).append(rule)
        for rules in prefilter_rules.values():
            rules.sort(key=lambda rule: rule.position or 0)
        rows = []
        for kind, records in (
            ("Intrusion", config.intrusion_policies),
            ("Network analysis", config.network_analysis_policies),
            ("DNS", config.dns_policies),
            ("Identity", config.identity_policies),
            ("Prefilter", config.prefilter_policies),
            ("Variable set", config.variable_sets),
        ):
            for item in records:
                details = {
                    "policy": item.raw_extra,
                    "attributes": item.source_attributes,
                }
                if kind == "Intrusion":
                    details["snort_version"] = item.snort_version
                rules = (
                    prefilter_rules.get(item.source_id, [])
                    if kind == "Prefilter"
                    else getattr(item, "rules", None)
                )
                if rules is not None:
                    details["rules"] = [
                        rule.model_dump(exclude_none=True) for rule in rules
                    ]
                rows.append(
                    {
                        "name": item.name,
                        "source_id": item.source_id,
                        "policy_type": kind,
                        "source_plane": item.source_plane,
                        "scope": item.source_context,
                        "details": details,
                    }
                )
        return rows
    if section in RESOURCE_SECTIONS:
        rows = [
            {
                "name": item.name,
                "source_id": item.source_id,
                "type": item.source_attributes.get("native_type")
                or item.source_attributes.get("resource_type"),
                "details": ({**item.raw_extra, "url_group_resolution": graph}
                            if (graph := getattr(derived, "url_group_graph", {}).get(id(item))) is not None
                            else {**item.raw_extra, "rule_states": {
                                key: value for key, value in item.raw_extra["rule_states"].items()
                                if key != "entries"
                            }} if item.source_attributes.get("resource_type") == "IntrusionPDL"
                            and "rule_states" in item.raw_extra else item.raw_extra),
                "source_plane": item.source_plane,
                "parent_policy_name": item.source_attributes.get("parent_policy_name")
                or item.source_attributes.get("parent_topology_name"),
                "source_attributes": item.source_attributes,
            }
            for item in config.native_resources
            if item.source_attributes.get("resource_type") in RESOURCE_SECTIONS[section]
        ]
        if section == "external_ca_metadata":
            from ..certificate_reporting import external_ca_rows

            rows = [{**evidence, **row} for evidence, row in zip(rows, external_ca_rows(config), strict=True)]
        if section == "vpn_policy_settings":
            from ..vpn_reporting import archived_vpn_settings, vpn_setting_details

            rows.extend({
                "name": item.name, "source_id": item.source_id,
                "type": item.source_attributes.get("native_type"), "source_plane": item.source_plane,
                "parent_policy_name": item.source_attributes.get("parent_topology_name"),
                "source_attributes": item.source_attributes,
                "details": {**item.raw_extra, "typed_settings": vpn_setting_details(item)},
            } for _, item in archived_vpn_settings(config))
            for row in rows:
                det = row.get("details") or {}
                resolved = [
                    f"{entry.get('name')}"
                    for entries in (det.get("bindings") or {}).values()
                    if isinstance(entries, list)
                    for entry in entries
                    if isinstance(entry, dict) and entry.get("status") == "Resolved" and entry.get("name")
                ]
                summary = {}
                for k in ("accept-remote-conns", "port-number", "dtls-port-number", "http-port",
                          "cert-auth-time-out", "life-time-seconds", "life-time-kilobytes",
                          "ike2-enabled", "ike1-enabled", "pfs", "rri", "route-based",
                          "nat-keepalive", "enable-split-tunneling", "enable-default-route", "use-iKE"):
                    v = det.get(k)
                    if v is not None and v != "-1":
                        summary[k] = v
                if det.get("typed_settings"):
                    row["typed_settings"] = det["typed_settings"]
                if resolved:
                    row["resolved_bindings"] = resolved
                if summary:
                    row["summary"] = summary
        elif section == "rule_classifications":
            for row in rows:
                det = row.get("details") or {}
                row.update(
                    {
                        "class": det.get("class"),
                        "priority": det.get("priority"),
                        "ord": det.get("ord"),
                        "read_only": det.get("read_only"),
                        "description": det.get("description"),
                    }
                )
        elif section == "file_lists":
            for row in rows:
                det = row.get("details") or {}
                row.update(
                    {
                        "list_type": det.get("type"),
                        "sourcefire_provided": det.get("sourcefire_provided"),
                        "lists_count": det.get("lists_count"),
                        "files_count": det.get("files_count"),
                    }
                )
        elif section == "geolocation_configuration":
            for row in rows:
                det = row.get("details") or {}
                row.update(
                    {
                        "geo_literals_count": det.get("geo_literals_count"),
                        "geo_objects_count": det.get("geo_objects_count"),
                    }
                )
        elif section == "url_reputation":
            for row in rows:
                det = row.get("details") or {}
                row.update({"min": det.get("min"), "max": det.get("max"), "unknown": det.get("unknown")})
        elif section == "network_discovery":
            for row in rows:
                det = row.get("details") or {}
                row.update({"description": det.get("description"), "rule_count": det.get("rule_count")})
        elif section == "url_objects":
            for row in rows:
                det = row.get("details") or {}
                graph = det.get("url_group_resolution") or {}
                row.update(
                    {
                        "entry_count": det.get("entry_count_observed"),
                        "is_group": det.get("is_group"),
                        "group_status": graph.get("status"),
                        "entries": det.get("entries"),
                        "unverified_host_patterns": det.get("unverified_host_patterns"),
                    }
                )
        elif section == "security_intelligence":
            for row in rows:
                det = row.get("details") or {}
                row.update(
                    {
                        "entry_count": det.get("entry_count_observed"),
                        "source_state": det.get("source_state"),
                        "entries": det.get("entries"),
                    }
                )
        return rows
    if section == "archived_vpn_evidence":
        return list(
            getattr(derived, "archived_vpn_rows", ())
            or config.source_metadata.get("lina_vpn_evidence", [])
        )
    if section == "archived_ha_evidence":
        evidence = config.archived_device_evidence
        return [row.model_dump(mode="python", exclude_unset=True) for row in evidence.ha_records] if evidence else []
    if section == "archived_interface_evidence":
        return [
            *config.source_metadata.get("lina_interface_reconciliation", []),
            *({"source_plane": item.source_plane, "source_id": item.source_id,
               "source_context": item.source_context, "name": item.name,
               "nameif": item.raw_extra.get("native_interface_fields", {}).get("PixF1InterfaceIfName")
               or item.raw_extra.get("interface-name"),
               "address": item.raw_extra.get("ip-address")
               or item.raw_extra.get("native_interface_fields", {}).get("PixF1InterfaceIpAddr"),
               "vlan_id": item.raw_extra.get("native_interface_fields", {}).get("PixF1InterfaceVLAN")
               or item.raw_extra.get("vlan-id"),
               "enabled": item.raw_extra.get("native_interface_fields", {}).get("PixF1InterfaceEnabled"),
               "management_only": item.raw_extra.get("native_interface_fields", {}).get("PixF1InterfaceManagementOnly"),
               "mtu": item.raw_extra.get("native_interface_fields", {}).get("PixF1MTU"),
               "details": item.raw_extra, "source_attributes": item.source_attributes}
              for item in config.native_resources
              if item.source_attributes.get("resource_type") == "VMSInterface"),
        ]
    return []
