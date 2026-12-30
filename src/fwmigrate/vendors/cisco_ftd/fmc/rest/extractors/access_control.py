"""Access control policy and policy-assignment extractors for Cisco FMC."""

from __future__ import annotations

from fwmigrate.sanitization.secret_redaction import sanitize_source_attributes

from ....model import (
    CiscoFTDAccessControlDefaultAction,
    CiscoFTDAccessControlLoggingSetting,
    CiscoFTDAccessControlPolicy,
    CiscoFTDAccessControlRule,
    CiscoFTDAccessPolicyInheritanceSettings,
    CiscoFTDPolicyAssignment,
    CiscoFTDSecurityIntelligencePolicy,
)
from .context_imports import FMCParsingContext, acp_refs, items_of, ref_field, reference, refs, refs_field


def extract_access_control(ctx: FMCParsingContext) -> dict[str, list]:
    policy_assignments = [
        ctx.record(
            item,
            index,
            CiscoFTDPolicyAssignment,
            source_path="objects/policy_assignments",
            policy=ref_field(item, "policy"),
            targets=refs_field(item, "targets"),
            explicit_fields=[
                field for field, key in (("policy", "policy"), ("targets", "targets")) if key in item
            ],
        )
        for index, item in enumerate(ctx.objects.get("policy_assignments", []), 1)
    ]

    acp_policies = []
    acp_logging_settings = []
    acp_security_intelligence = []
    acp_default_actions = []
    acp_inheritance_settings = []

    for policy_index, policy in enumerate(items_of(ctx.payload.get("access_policies")), 1):
        policy_name = str(policy["name"]) if policy.get("name") is not None else None
        acp_rules = []
        for rule_index, item in enumerate(items_of(policy.get("rules")), 1):
            metadata = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
            apps = item.get("applications") if isinstance(item.get("applications"), dict) else {}
            urls = item.get("urls") if isinstance(item.get("urls"), dict) else {}
            url_categories = urls.get("urlCategoriesWithReputation")
            if "urlCategoriesWithReputation" in urls:
                url_categories = [
                    entry.get("category", entry) if isinstance(entry, dict) else entry
                    for entry in items_of(url_categories)
                ]
            acp_values = {
                "policy_id": str(policy.get("id")) if policy.get("id") is not None else None,
                "policy_name": policy_name,
                "enabled": item.get("enabled"),
                "position": item.get("position", metadata.get("ruleIndex")),
                "collection_order": rule_index,
                "section": metadata.get("section"),
                "category": metadata.get("category"),
                "action": item.get("action"),
                "comments": item.get("comments"),
                "source_zones": acp_refs(item, "sourceZones"),
                "destination_zones": acp_refs(item, "destinationZones"),
                "source_networks": acp_refs(item, "sourceNetworks"),
                "destination_networks": acp_refs(item, "destinationNetworks"),
                "source_ports": acp_refs(item, "sourcePorts"),
                "destination_ports": acp_refs(item, "destinationPorts"),
                "source_dynamic_objects": acp_refs(item, "sourceDynamicObjects"),
                "destination_dynamic_objects": acp_refs(item, "destinationDynamicObjects"),
                "vlan_tags": acp_refs(item, "vlanTags"),
                "source_security_group_tags": acp_refs(item, "sourceSecurityGroupTags"),
                "destination_security_group_tags": acp_refs(item, "destinationSecurityGroupTags"),
                "realm": reference(item["realm"]) if "realm" in item and item["realm"] is not None else None,
                "realm_users": acp_refs(item, "realmUsers"),
                "users": acp_refs(item, "users"),
                "user_groups": acp_refs(item, "realmUserGroups"),
                "applications": acp_refs(apps, "applications"),
                "application_filters": acp_refs(apps, "applicationFilters"),
                "inline_application_filters": acp_refs(apps, "inlineApplicationFilters"),
                "urls": sanitize_source_attributes(urls) if "urls" in item else None,
                "url_categories": refs(url_categories) if url_categories is not None else None,
                "time_range": reference(item["timeRange"]) if item.get("timeRange") is not None else None,
                "intrusion_policy": reference(item["ipsPolicy"]) if item.get("ipsPolicy") is not None else None,
                "variable_set": reference(item["variableSet"]) if item.get("variableSet") is not None else None,
                "file_policy": reference(item["filePolicy"]) if item.get("filePolicy") is not None else None,
                "log_begin": item.get("logBegin"),
                "log_end": item.get("logEnd"),
                "logging": sanitize_source_attributes(
                    {
                        key: item[key]
                        for key in ("logFiles", "sendEventsToFMC", "enableSyslog", "advancedLogging")
                        if key in item
                    }
                )
                or None,
                "source_attributes": {"policy_id": policy.get("id"), "policy_name": policy_name},
            }
            acp_values["explicit_fields"] = [
                key
                for key, present in (
                    ("enabled", "enabled" in item),
                    ("position", "position" in item or "ruleIndex" in metadata),
                    ("section", "section" in metadata),
                    ("category", "category" in metadata),
                    ("action", "action" in item),
                    ("comments", "comments" in item),
                    ("source_zones", "sourceZones" in item),
                    ("destination_zones", "destinationZones" in item),
                    ("source_networks", "sourceNetworks" in item),
                    ("destination_networks", "destinationNetworks" in item),
                    ("source_ports", "sourcePorts" in item),
                    ("destination_ports", "destinationPorts" in item),
                    ("source_dynamic_objects", "sourceDynamicObjects" in item),
                    ("destination_dynamic_objects", "destinationDynamicObjects" in item),
                    ("vlan_tags", "vlanTags" in item),
                    ("source_security_group_tags", "sourceSecurityGroupTags" in item),
                    ("destination_security_group_tags", "destinationSecurityGroupTags" in item),
                    ("realm", "realm" in item),
                    ("realm_users", "realmUsers" in item),
                    ("users", "users" in item),
                    ("user_groups", "realmUserGroups" in item),
                    ("applications", "applications" in item),
                    ("time_range", "timeRange" in item),
                    ("application_filters", "applicationFilters" in apps),
                    ("inline_application_filters", "inlineApplicationFilters" in apps),
                    ("urls", "urls" in item),
                    ("url_categories", "urlCategoriesWithReputation" in urls),
                    ("intrusion_policy", "ipsPolicy" in item),
                    ("variable_set", "variableSet" in item),
                    ("file_policy", "filePolicy" in item),
                    ("log_begin", "logBegin" in item),
                    ("log_end", "logEnd" in item),
                    (
                        "logging",
                        any(key in item for key in ("logFiles", "sendEventsToFMC", "enableSyslog", "advancedLogging")),
                    ),
                )
                if present
            ]
            acp_rules.append(ctx.record(
                item,
                rule_index,
                CiscoFTDAccessControlRule,
                source_path="access_policies/rules",
                parent_keys=(str(policy["id"]),) if policy.get("id") is not None else (),
                **acp_values,
            ))

        policy_metadata = policy.get("metadata") if isinstance(policy.get("metadata"), dict) else {}
        acp_policies.append(
            ctx.record(
                policy,
                policy_index,
                CiscoFTDAccessControlPolicy,
                source_path="access_policies",
                rules=acp_rules if "rules" in policy else None,
                description=policy.get("description"),
                inherit=policy_metadata.get("inherit") if "inherit" in policy_metadata else None,
                base_policy=ref_field(policy_metadata, "parentPolicy") or ref_field(policy, "basePolicy"),
                default_action=ref_field(policy, "defaultAction"),
                prefilter_policy=ref_field(policy, "prefilterPolicy", "associatedPrefilterPolicy"),
                network_analysis_policy=ref_field(policy, "networkAnalysisPolicy", "networkanalysispolicy"),
                decryption_policy=ref_field(policy, "decryptionPolicy"),
                dns_policy=ref_field(policy, "dnsPolicy"),
                identity_policy=ref_field(policy, "identityPolicy"),
                logging_settings=sanitize_source_attributes(policy.get("loggingSettings", policy.get("logging_settings")))
                if isinstance(policy.get("loggingSettings", policy.get("logging_settings")), dict)
                else None,
                explicit_fields=[
                    field
                    for field, present in (
                        ("description", "description" in policy),
                        ("inherit", "inherit" in policy_metadata),
                        ("base_policy", "parentPolicy" in policy_metadata or "basePolicy" in policy),
                        ("default_action", "defaultAction" in policy),
                        ("prefilter_policy", ("prefilterPolicy", "associatedPrefilterPolicy")),
                        ("network_analysis_policy", ("networkAnalysisPolicy", "networkanalysispolicy")),
                        ("decryption_policy", ("decryptionPolicy",)),
                        ("dns_policy", ("dnsPolicy",)),
                        ("identity_policy", ("identityPolicy",)),
                        (
                            "logging_settings",
                            isinstance(policy.get("loggingSettings", policy.get("logging_settings")), dict),
                        ),
                    )
                    if (present if isinstance(present, bool) else any(key in policy for key in present))
                ],
            )
        )
        parent_policy_id = str(policy.get("id")) if policy.get("id") is not None else None
        for target, cls, key in (
            (acp_logging_settings, CiscoFTDAccessControlLoggingSetting, "logging_settings"),
            (acp_security_intelligence, CiscoFTDSecurityIntelligencePolicy, "security_intelligence"),
        ):
            target.extend(
                ctx.record(
                    item,
                    index,
                    cls,
                    source_path=f"access_policies/{key}",
                    parent_keys=(parent_policy_id,) if parent_policy_id else (),
                    policy_id=parent_policy_id,
                    policy_name=policy_name,
                    source_attributes={"parent_policy_id": parent_policy_id, "parent_policy_name": policy_name},
                    explicit_fields=["name"] if "name" in item else [],
                )
                for index, item in enumerate(items_of(policy.get(key)), 1)
            )
        acp_default_actions.extend(
            ctx.record(
                item,
                index,
                CiscoFTDAccessControlDefaultAction,
                source_path="access_policies/default_actions",
                parent_keys=(str(policy["id"]),) if policy.get("id") is not None else (),
                policy_id=str(policy.get("id")) if policy.get("id") is not None else None,
                action=item.get("action"),
                explicit_fields=["action"] if "action" in item else [],
                source_attributes={"parent_policy_id": policy.get("id"), "parent_policy_name": policy_name},
            )
            for index, item in enumerate(items_of(policy.get("default_actions")), 1)
        )
        acp_inheritance_settings.extend(
            ctx.record(
                item,
                index,
                CiscoFTDAccessPolicyInheritanceSettings,
                source_path="access_policies/inheritance_settings",
                parent_keys=(str(policy["id"]),) if policy.get("id") is not None else (),
                policy_id=str(policy.get("id")) if policy.get("id") is not None else None,
                base_policy=ref_field(item, "basePolicy"),
                description=item.get("description"),
                explicit_fields=[
                    field for field, key in (("base_policy", "basePolicy"), ("description", "description")) if key in item
                ],
                source_attributes={"parent_policy_id": policy.get("id"), "parent_policy_name": policy_name},
            )
            for index, item in enumerate(items_of(policy.get("inheritance_settings")), 1)
        )

    return {
        "policy_assignments": policy_assignments,
        "access_control_policies": acp_policies,
        "access_control_logging_settings": acp_logging_settings,
        "security_intelligence_policies": acp_security_intelligence,
        "access_control_default_actions": acp_default_actions,
        "access_policy_inheritance_settings": acp_inheritance_settings,
    }
