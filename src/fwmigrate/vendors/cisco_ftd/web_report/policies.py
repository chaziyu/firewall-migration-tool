from __future__ import annotations

from typing import Any

from fwmigrate.sanitization.secret_redaction import sanitize_source_attributes, sanitize_source_value
from fwmigrate.source_reporting.cell_values import match_conditions_text


def build_acp_policy_rows(
    *, config, is_fmc_backup, ref, result, scope, scope_details, selector, source_name
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for policy in config.access_control_policies:
        policy_id = policy.source_id
        policy_name = source_name(policy)
        for index, rule in enumerate(policy.rules or (), 1):
            details = scope_details(rule)
            acl = getattr(getattr(result, "derived", None), "acl_evidence", {}).get(
                rule.source_attributes.get("native_rule_id")
            )
            rows.append(
                {
                    "policy_id": policy_id,
                    "policy_name": policy_name,
                    "rule_id": rule.source_id,
                    **(
                        {"native_rule_id": rule.source_attributes.get("native_rule_id")}
                        if is_fmc_backup
                        else {}
                    ),
                    **(
                        {"acl_status": acl["status"], "acl_evidence": acl}
                        if acl
                        else {}
                    ),
                    "position": rule.position,
                    "collection_order": rule.collection_order or index,
                    "name": source_name(rule),
                    "unsupported_conditions": rule.raw_extra.get(
                        "backup_unverified_condition_fields", []
                    ),
                    "source_addresses": selector(rule.source_networks),
                    "destination_addresses": selector(rule.destination_networks),
                    "source_interfaces": selector(rule.source_zones),
                    "destination_interfaces": selector(rule.destination_zones),
                    "source_ports": selector(rule.source_ports),
                    "services": selector(rule.destination_ports),
                    "applications": [
                        ref(item) for item in (rule.applications or ()) if ref(item)
                    ],
                    "urls": (rule.urls or {})
                    if is_fmc_backup
                    else [ref(item) for item in (rule.urls or ()) if ref(item)],
                    "url_categories": [ref(item) for item in rule.url_categories or ()],
                    "inline_application_filters": [
                        ref(item) for item in rule.inline_application_filters or ()
                    ],
                    "application_filters": [
                        ref(item) for item in rule.application_filters or ()
                    ],
                    "default_settings": policy.source_attributes.get(
                        "default_settings"
                    ),
                    "comments": rule.comments,
                    **{
                        key: [ref(item) for item in getattr(rule, key) or ()]
                        for key in (
                            "source_dynamic_objects",
                            "destination_dynamic_objects",
                            "source_security_group_tags",
                            "destination_security_group_tags",
                            "users",
                            "vlan_tags",
                        )
                    },
                    "schedule": ref(rule.time_range),
                    "action": rule.action,
                    "default_action": ref(policy.default_action)
                    if policy.default_action
                    else None,
                    "enabled": rule.enabled,
                    "intrusion_policy": ref(rule.intrusion_policy)
                    if rule.intrusion_policy
                    else None,
                    "variable_set": ref(rule.variable_set)
                    if rule.variable_set
                    else None,
                    "file_policy": ref(rule.file_policy) if rule.file_policy else None,
                    "logging": rule.logging,
                    "log_begin": rule.log_begin,
                    "log_end": rule.log_end,
                    **({"safe_search": rule.safe_search, "safe_search_action": rule.safe_search_action,
                        "use_global_logging": (rule.logging or {}).get("useGlobalLogging")}
                       if is_fmc_backup else {}),
                    "realm": ref(rule.realm),
                    "realm_users": [ref(item) for item in rule.realm_users or ()],
                    "user_groups": [ref(item) for item in rule.user_groups or ()],
                    **({"additional_settings": sanitize_source_attributes(rule.raw_extra)} if is_fmc_backup else {}),
                    "section": rule.section,
                    "category": rule.category,
                    "source_plane": rule.source_plane,
                    "scope": scope(rule),
                    "scope_details": details,
                    **details,
                }
            )
    for row in rows:
        conditions = []
        for key, label in (
            ("source_ports", "Source ports"), ("applications", "Applications"),
            ("application_filters", "Application filters"), ("inline_application_filters", "Inline application filters"),
            ("users", "Users"), ("realm_users", "Realm users"), ("user_groups", "User groups"),
            ("realm", "Realm"), ("urls", "URLs"), ("url_categories", "URL categories"),
            ("source_dynamic_objects", "Source dynamic objects"), ("destination_dynamic_objects", "Destination dynamic objects"),
            ("source_security_group_tags", "Source security groups"), ("destination_security_group_tags", "Destination security groups"),
            ("vlan_tags", "VLAN tags"), ("schedule", "Schedule"), ("unsupported_conditions", "Unverified conditions"),
        ):
            value = row.get(key)
            universal = {"", "any", "all", "always", "none"} if key == "schedule" else {"", "any", "all"}
            if isinstance(value, str) and value.strip().lower() in universal:
                continue
            if isinstance(value, list):
                value = [item for item in value if not isinstance(item, str) or item.strip().lower() not in universal]
            if is_fmc_backup and key == "urls" and isinstance(value, dict):
                # The complete native selectors remain in the row's URL details.
                value = ", ".join(
                    f"{name.replace('_', ' ').capitalize()} ({len(entries)})"
                    if isinstance(entries, (list, dict, tuple)) else f"{name.replace('_', ' ').capitalize()} (reported)"
                    for name, entries in value.items() if entries
                )
            if is_fmc_backup and key == "source_ports" and (
                isinstance(value, str) and value.strip().lower() == "unknown"
                or isinstance(value, list) and len(value) == 1
                and isinstance(value[0], str) and value[0].strip().lower() == "unknown"
            ):
                # Keep the original selector in the row; summarize its coverage separately.
                row["selector_coverage"] = "Source ports unverified"
                continue
            conditions.append((label, sanitize_source_value(key, value)))
        row["match_conditions"] = match_conditions_text(conditions)
    return rows


def _nat_svc(field_val, *, is_fmc_backup, ref, svc_def_by_name):
    label = ref(field_val)
    if is_fmc_backup:
        return label
    if isinstance(label, str) and label.startswith("SVC_") and label in svc_def_by_name:
        return svc_def_by_name[label]
    return label


def build_nat_rows(
    config, source_name, ref, _nat_svc, is_fmc_backup, scope_details, scope, nat_evidence=None
):
    nat_rows = []
    for policy in config.nat_policies:
        synthetic = policy.source_attributes.get("synthetic_container")
        policy_id = None if synthetic else policy.source_id
        policy_name = None if synthetic else source_name(policy)
        nat_seq = 0
        for collection, rules in (
            ("manual-before-auto", policy.manual_rules_before_auto),
            ("auto", policy.auto_rules),
            ("manual-after-auto", policy.manual_rules_after_auto),
            ("unclassified-manual", policy.unclassified_manual_rules),
            ("fdm", policy.rules),
        ):
            for rule in rules or ():
                nat_seq += 1
                original = [
                    ref(getattr(rule, field, None))
                    for field in (
                        "original_source",
                        "original_destination",
                        "original_network",
                        "owning_network",
                    )
                ]
                translated = [
                    ref(getattr(rule, field, None))
                    for field in (
                        "translated_source",
                        "translated_destination",
                        "translated_network",
                    )
                ]
                orig_svcs = [
                    _nat_svc(getattr(rule, field, None))
                    for field in (
                        "original_source_port",
                        "original_destination_port",
                        "original_source_service",
                        "original_destination_service",
                    )
                ]
                trans_svcs = [
                    _nat_svc(getattr(rule, field, None))
                    for field in (
                        "translated_source_port",
                        "translated_destination_port",
                        "translated_source_service",
                        "translated_destination_service",
                    )
                ]
                auto_original, auto_translated, auto_protocol = None, None, None
                if is_fmc_backup and collection == "auto":
                    original = [original[2] or original[3]]
                    auto_original, auto_translated, auto_protocol = archived_auto_nat_services(rule)
                    orig_svcs.append(auto_original)
                    trans_svcs.append(auto_translated)
                orig_list = [item for item in original if item]
                trans_list = [item for item in translated if item]
                orig_svc_list = [item for item in orig_svcs if item]
                trans_svc_list = [item for item in trans_svcs if item]
                details = scope_details(rule)
                nat_pos = getattr(rule, "position", None)
                if nat_pos is None and collection != "auto" and not is_fmc_backup:
                    nat_pos = nat_seq
                nat_seq_val = getattr(rule, "sequence", None)
                if nat_seq_val is None and collection != "auto" and not is_fmc_backup:
                    nat_seq_val = nat_seq
                nat_rows.append(
                    {
                        **({"nat_source_evidence": evidence} if (evidence := (nat_evidence or {}).get(
                            "vms" if rule.source_plane == "fmc-backup-vms" else "lina", {}).get(
                            rule.source_id if rule.source_plane == "fmc-backup-vms" else
                            rule.source_attributes.get("source_line_number"))) else {}),
                        "policy_id": policy_id,
                        "policy_name": policy_name,
                        "rule_id": rule.source_id,
                        "name": source_name(rule),
                        "position": nat_pos,
                        "sequence": nat_seq_val,
                        "translation_type": getattr(rule, "nat_type", None)
                        or getattr(rule, "rule_type", None),
                        "original_addresses": orig_list,
                        "translated_addresses": trans_list,
                        "original_services": orig_svc_list,
                        "translated_services": trans_svc_list,
                        "service_translation": bool(orig_svc_list != trans_svc_list),
                        "unchanged_service": bool(
                            orig_svc_list and orig_svc_list == trans_svc_list
                        ),
                        "ingress_interfaces": [ref(rule.source_interface)]
                        if getattr(rule, "source_interface", None)
                        else [],
                        "egress_interfaces": [ref(rule.destination_interface)]
                        if getattr(rule, "destination_interface", None)
                        else [],
                        "identity_nat": (
                            None
                            if is_fmc_backup
                            else bool(orig_list and orig_list == trans_list)
                        ),
                        "identity_operands": bool(
                            orig_list
                            and orig_list == trans_list
                            and orig_svc_list == trans_svc_list
                        ),
                        "interface_pat": getattr(rule, "interface_pat", None)
                        if is_fmc_backup
                        else "interface" in trans_list,
                        **(
                            {
                                "section": collection,
                                "evaluation_order": "Unverified",
                                "nat_options": rule.raw_extra,
                                "auto_original_service": auto_original,
                                "auto_translated_service": auto_translated,
                                "auto_service_protocol": auto_protocol,
                                "enabled": rule.enabled,
                                "dns": rule.dns,
                                "route_lookup": rule.route_lookup,
                                "no_proxy_arp": rule.no_proxy_arp,
                                **{
                                    key: ref(getattr(rule, key, None))
                                    for key in (
                                        "original_source",
                                        "translated_source",
                                        "original_destination",
                                        "translated_destination",
                                        "original_source_service",
                                        "translated_source_service",
                                        "original_destination_service",
                                        "translated_destination_service",
                                    )
                                },
                            }
                            if is_fmc_backup
                            else {}
                        ),
                        "source_kind": collection,
                        "source_plane": rule.source_plane,
                        "source_order": getattr(
                            rule, "observed_collection_order", None
                        ),
                        "scope": scope(rule),
                        "scope_details": details,
                        **details,
                    }
                )
    return nat_rows


def archived_auto_nat_services(rule):
    """Preserve Auto NAT service operands without assuming packet direction."""
    if rule.source_plane != "fmc-backup-lina":
        return None, None, None
    extra = rule.raw_extra
    return extra.get("original_service"), extra.get("translated_service"), extra.get("service_protocol")
