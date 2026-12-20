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
    if section in TYPED_SECTIONS:
        rows = list(_typed_rows(config, section))
        if config.source_plane == "fmc-backup" and derived is not None:
            for row in rows:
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
                                "field",
                                "source_plane",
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
        return [
            {
                "name": item.name,
                "source_id": item.source_id,
                "type": item.source_attributes.get("native_type")
                or item.source_attributes.get("resource_type"),
                "details": item.raw_extra,
                "source_plane": item.source_plane,
                "parent_policy_name": item.source_attributes.get("parent_policy_name")
                or item.source_attributes.get("parent_topology_name"),
                "source_attributes": item.source_attributes,
            }
            for item in config.native_resources
            if item.source_attributes.get("resource_type") in RESOURCE_SECTIONS[section]
        ]
    if section == "archived_vpn_evidence":
        return list(
            getattr(derived, "archived_vpn_rows", ())
            or config.source_metadata.get("lina_vpn_evidence", [])
        )
    if section == "archived_ha_evidence":
        return config.source_metadata.get("archived_device_evidence", {}).get(
            "ha_records", []
        )
    if section == "archived_interface_evidence":
        return config.source_metadata.get("lina_interface_reconciliation", [])
    return []
