"""Cisco FTD derived view builders for access-control, inspection, and intrusion policies."""

from __future__ import annotations

from typing import Any

from ..model import CiscoFTDConfig, CiscoFTDReference
from ..relationships.references import FTDReferenceKind, FTDReferenceResolver
from .objects import ANY_NETWORK_TOKENS, NETWORK_KINDS, SERVICE_KINDS

ACP_KINDS = {
    "source_zones": (FTDReferenceKind.SECURITY_ZONE,),
    "destination_zones": (FTDReferenceKind.SECURITY_ZONE,),
    "source_networks": NETWORK_KINDS,
    "destination_networks": NETWORK_KINDS,
    "source_ports": SERVICE_KINDS,
    "destination_ports": SERVICE_KINDS,
    "source_dynamic_objects": NETWORK_KINDS,
    "destination_dynamic_objects": NETWORK_KINDS,
    "realm_users": (FTDReferenceKind.REALM_USER,),
    "users": (FTDReferenceKind.REALM_USER,),
    "user_groups": (FTDReferenceKind.REALM_USER_GROUP,),
    "applications": (FTDReferenceKind.APPLICATION,),
    "url_categories": (FTDReferenceKind.URL_CATEGORY,),
    "vlan_tags": (FTDReferenceKind.VLAN_OBJECT,),
}
ACP_REFERENCE_FIELDS = (
    *ACP_KINDS,
    "source_security_group_tags",
    "destination_security_group_tags",
    "application_filters",
    "inline_application_filters",
)


def resolve_policy_and_inspection(
    resolver: FTDReferenceResolver,
    config: CiscoFTDConfig,
) -> tuple[list[Any], list[dict[str, Any]], list[dict[str, Any]]]:
    resolve = resolver.resolve
    acp_rules = [rule for policy in config.access_control_policies for rule in (policy.rules or [])]

    if config.source_plane == "fmc-backup":
        def original_client_references(owner, settings, prefix):
            native = settings.get("native_rule_settings", {})
            original = native.get("original_client_networks", {})
            for uid in original.get("object_ids", ()):
                resolve(owner, prefix + "original_client_networks", CiscoFTDReference(source_id=uid), NETWORK_KINDS)
            for field, evidence in native.get("partial_network_selectors", {}).items():
                for uid in evidence.get("object_ids", ()):
                    resolve(owner, prefix + field + ".partial", CiscoFTDReference(source_id=uid), NETWORK_KINDS)
            # Geographic objects have no registered reference kind in this model.

        selector_kinds = {
            "source_ports": SERVICE_KINDS,
            "destination_ports": SERVICE_KINDS,
            "source_zones": (FTDReferenceKind.SECURITY_ZONE,),
            "destination_zones": (FTDReferenceKind.SECURITY_ZONE,),
            "source_networks": NETWORK_KINDS,
            "destination_networks": NETWORK_KINDS,
            "vlan_tags": (FTDReferenceKind.VLAN_OBJECT,),
        }
        # Attribute each embedded assignment to its own ACP only when the
        # native parent is unique in this revision and domain.
        parents = {}
        for parent in config.access_control_policies:
            key = (parent.source_context, parent.domain_id, parent.source_id)
            parents[key] = parent if parent.source_id and key not in parents else None
            # These are policy-level advanced defaults, separate from the
            # default action and individual rule selections.
            defaults = parent.raw_extra.get("native_policy_settings", {}).get("intrusionDefaults", {})
            for field, kind in (("ipsPolicy", FTDReferenceKind.INTRUSION_POLICY),
                                ("varset", FTDReferenceKind.VARIABLE_SET)):
                if uid := defaults.get(field):
                    resolve(parent, "advanced.intrusionDefaults." + field, CiscoFTDReference(source_id=uid), (kind,))
            for field, kind in (("ipsPolicy", FTDReferenceKind.INTRUSION_POLICY),
                                ("snort3IpsPolicy", FTDReferenceKind.INTRUSION_POLICY),
                                ("varset", FTDReferenceKind.VARIABLE_SET),
                                ("filePolicy", FTDReferenceKind.FILE_POLICY)):
                uid = parent.source_attributes.get("default_settings", {}).get(field)
                if uid:
                    resolve(parent, "defaultRule." + field, CiscoFTDReference(source_id=uid), (kind,))
        for assignment in config.security_intelligence_policies:
            owner = parents.get((assignment.source_context, assignment.domain_id, assignment.policy_id)) or assignment
            for family in ("networkWhitelist", "networkBlacklist", "urlWhitelist", "urlBlacklist", "fileBlacklist"):
                group = assignment.raw_extra.get(family, {})
                for field in ("list", "object"):
                    kinds = ((FTDReferenceKind.SECURITY_INTELLIGENCE_SOURCE,) if field == "list" else
                             NETWORK_KINDS if family.startswith("network") else (FTDReferenceKind.URL_OBJECT,))
                    if family == "fileBlacklist" and field == "object":
                        continue
                    for entry in group.get(field, []):
                        uid = entry.get("uuid") if isinstance(entry, dict) else entry
                        if uid:
                            resolve(owner, f"securityIntelligence.{family}.{field}", CiscoFTDReference(source_id=uid), kinds)
                        if isinstance(entry, dict) and entry.get("zone"):
                            resolve(owner, f"securityIntelligence.{family}.zone",
                                    CiscoFTDReference(source_id=entry["zone"]), (FTDReferenceKind.SECURITY_ZONE,))
        for policy in config.identity_policies:
            for category in policy.raw_extra.get("categories", []):
                for rule in category["rules"]:
                    for field_name, refs in rule["selectors"].items():
                        for ref in refs:
                            resolve(policy, "identity_rules." + field_name,
                                    CiscoFTDReference.model_validate(ref), selector_kinds[field_name])
        for policy in config.prefilter_policies:
            for section in policy.raw_extra.get("rule_sets", []):
                for ident in section["rules"]:
                    if not ident:
                        continue
                    resolve(policy, "rule_sets", CiscoFTDReference(source_id=ident), (FTDReferenceKind.PREFILTER_RULE,))
        for rule in config.prefilter_rules:
            for field_name, refs in rule.conditions.items():
                for ref in refs:
                    resolve(rule, field_name, CiscoFTDReference.model_validate(ref), selector_kinds[field_name])
        for resource in config.native_resources:
            if resource.source_attributes.get("resource_type") == "UnassignedFirewallRule":
                rule = resource.raw_extra.get("rule", {})
                original_client_references(resource, rule.get("raw_extra", {}), "standalone_rule.")
                for field_name, kinds in ACP_KINDS.items():
                    for ref in rule.get(field_name) or ():
                        resolve(resource, "standalone_rule." + field_name,
                                CiscoFTDReference.model_validate(ref), kinds,
                                special=ANY_NETWORK_TOKENS if field_name in {
                                    "source_networks", "destination_networks"
                                } else frozenset())
                for field_name, kind in (
                    ("intrusion_policy", FTDReferenceKind.INTRUSION_POLICY),
                    ("variable_set", FTDReferenceKind.VARIABLE_SET),
                    ("file_policy", FTDReferenceKind.FILE_POLICY),
                    ("time_range", FTDReferenceKind.TIME_RANGE),
                ):
                    if ref := rule.get(field_name):
                        resolve(resource, "standalone_rule." + field_name,
                                CiscoFTDReference.model_validate(ref), (kind,))
                for field_name, kind in (("objects", FTDReferenceKind.URL_OBJECT),
                                         ("lists", FTDReferenceKind.SECURITY_INTELLIGENCE_SOURCE)):
                    for uid in (rule.get("urls") or {}).get(field_name, ()):
                        resolve(resource, "standalone_rule.urls." + field_name,
                                CiscoFTDReference(source_id=uid), (kind,))
                continue
            if resource.source_attributes.get("resource_type") != "NetworkDiscovery":
                continue
            for rule in resource.raw_extra.get("rules", []):
                for entry in rule.get("networks", []):
                    if entry.get("type") == "object" and entry.get("uuid"):
                        resolve(resource, "rules.networks", CiscoFTDReference(source_id=entry["uuid"]), NETWORK_KINDS)

    for rule in acp_rules:
        for field_name, kinds in ACP_KINDS.items():
            for value in getattr(rule, field_name) or []:
                resolve(
                    rule,
                    field_name,
                    value,
                    kinds,
                    special=ANY_NETWORK_TOKENS if field_name in {"source_networks", "destination_networks"} else frozenset(),
                )

    for rule in acp_rules:
        if config.source_plane == "fmc-backup":
            original_client_references(rule, rule.raw_extra, "")
        if config.source_plane == "fmc-backup" and rule.urls:
            for field, kind in (("objects", FTDReferenceKind.URL_OBJECT),
                                ("lists", FTDReferenceKind.SECURITY_INTELLIGENCE_SOURCE)):
                for ident in rule.urls.get(field, []):
                    resolve(rule, "urls." + field, CiscoFTDReference(source_id=ident), (kind,))
        for field_name, kind in (
            ("realm", FTDReferenceKind.REALM),
            ("time_range", FTDReferenceKind.TIME_RANGE),
            ("intrusion_policy", FTDReferenceKind.INTRUSION_POLICY),
            ("variable_set", FTDReferenceKind.VARIABLE_SET),
            ("file_policy", FTDReferenceKind.FILE_POLICY),
        ):
            value = getattr(rule, field_name)
            if value is not None:
                resolve(rule, field_name, value, (kind,))

    inspection_relationships: list[dict[str, Any]] = []
    for policy in config.access_control_policies:
        for field_name in ("decryption_policy", "dns_policy"):
            ref = getattr(policy, field_name)
            if ref is not None:
                inspection_relationships.append({
                    "relationship_type": "acp-policy-reference",
                    "policy_type": field_name.removesuffix("_policy"),
                    "policy_id": policy.source_id,
                    "policy_name": policy.name,
                    "reference_id": ref.source_id,
                    "reference_name": ref.name,
                    "field": field_name,
                    "source_plane": policy.source_plane,
                })
    for rule in acp_rules:
        if rule.file_policy is not None:
            inspection_relationships.append({
                "relationship_type": "acp-rule-reference",
                "policy_type": "file",
                "policy_id": rule.policy_id,
                "policy_name": rule.policy_name,
                "rule_id": rule.source_id,
                "rule_name": rule.name,
                "reference_id": rule.file_policy.source_id,
                "reference_name": rule.file_policy.name,
                "field": "file_policy",
                "source_plane": rule.source_plane,
            })
    for policy, rules, family in (
        *((item, item.rules, "file") for item in config.file_policies),
        *((item, item.rules, "decryption") for item in config.decryption_policies),
        *((item, rules, "dns") for item in config.dns_policies for rules in (item.rules, item.block_rules)),
    ):
        inspection_relationships.append({
            "relationship_type": "policy",
            "policy_type": family,
            "policy_id": policy.source_id,
            "policy_name": policy.name,
            "rule_id": None,
            "rule_name": None,
            "collection_order": None,
            "source_plane": policy.source_plane,
        })
        for rule in rules or []:
            inspection_relationships.append({
                "relationship_type": "policy-rule",
                "policy_type": family,
                "policy_id": policy.source_id,
                "policy_name": policy.name,
                "rule_id": rule.source_id,
                "rule_name": rule.name,
                "collection_order": rule.collection_order,
                "rule_family": rule.source_attributes.get("rule_family"),
                "source_plane": rule.source_plane,
            })
            fields = {
                "file": (),
                "decryption": (
                    ("source_networks", NETWORK_KINDS),
                    ("destination_networks", NETWORK_KINDS),
                    ("source_ports", SERVICE_KINDS),
                    ("destination_ports", SERVICE_KINDS),
                    ("certificates", (FTDReferenceKind.CERTIFICATE,)),
                ),
                "dns": (
                    ("source_zones", (FTDReferenceKind.SECURITY_ZONE,)),
                    ("destination_zones", (FTDReferenceKind.SECURITY_ZONE,)),
                    ("source_networks", NETWORK_KINDS),
                    ("destination_networks", NETWORK_KINDS),
                    ("networks", NETWORK_KINDS),
                    ("vlan_tags", (FTDReferenceKind.VLAN_OBJECT,)),
                    ("lists_feeds", (FTDReferenceKind.SECURITY_INTELLIGENCE_SOURCE,)),
                ),
            }[family]
            for field_name, kinds in fields:
                for ref in getattr(rule, field_name) or []:
                    resolve(rule, field_name, ref, kinds)
                    inspection_relationships.append({
                        "relationship_type": "rule-reference",
                        "policy_type": family,
                        "policy_id": policy.source_id,
                        "policy_name": policy.name,
                        "rule_id": rule.source_id,
                        "rule_name": rule.name,
                        "field": field_name,
                        "reference_id": ref.source_id,
                        "reference_name": ref.name,
                        "rule_family": rule.source_attributes.get("rule_family"),
                        "source_plane": rule.source_plane,
                    })

    for policy in config.intrusion_policies:
        if policy.base_policy is not None:
            resolve(policy, "base_policy", policy.base_policy, (FTDReferenceKind.INTRUSION_POLICY,))
        if policy.variable_set is not None:
            resolve(policy, "variable_set", policy.variable_set, (FTDReferenceKind.VARIABLE_SET,))

    for policy in config.network_analysis_policies:
        if uid := policy.raw_extra.get("base_policy_id"):
            resolve(policy, "base_policy", CiscoFTDReference(source_id=uid),
                    (FTDReferenceKind.NETWORK_ANALYSIS_POLICY,))

    for policy in config.access_control_policies:
        for field_name, kind in (
            ("base_policy", FTDReferenceKind.ACCESS_CONTROL_POLICY),
            ("default_action", FTDReferenceKind.ACCESS_CONTROL_DEFAULT_ACTION),
            ("prefilter_policy", FTDReferenceKind.PREFILTER_POLICY),
            ("network_analysis_policy", FTDReferenceKind.NETWORK_ANALYSIS_POLICY),
            ("decryption_policy", FTDReferenceKind.DECRYPTION_POLICY),
            ("dns_policy", FTDReferenceKind.DNS_POLICY),
            ("identity_policy", FTDReferenceKind.IDENTITY_POLICY),
        ):
            value = getattr(policy, field_name, None)
            if value is not None:
                resolve(policy, field_name, value, (kind,))
    for setting in config.access_policy_inheritance_settings:
        if setting.base_policy is not None:
            resolve(setting, "base_policy", setting.base_policy, (FTDReferenceKind.ACCESS_CONTROL_POLICY,))
    for assignment in config.policy_assignments:
        if assignment.policy is not None:
            resolve(assignment, "policy", assignment.policy, (FTDReferenceKind.ACCESS_CONTROL_POLICY,))

    intrusion_relationships = _build_intrusion_relationships(config)
    return acp_rules, inspection_relationships, intrusion_relationships


def _build_intrusion_relationships(config: CiscoFTDConfig) -> list[dict[str, Any]]:
    intrusion_relationships: list[dict[str, Any]] = []
    linked_behaviors: set[tuple[str | None, str | None]] = set()
    for policy in config.intrusion_policies:
        policy_groups = [group for group in config.intrusion_rule_groups if group.parent_policy_id == policy.source_id]
        policy_behaviors = [item for item in config.intrusion_rule_behaviors if item.parent_policy_id == policy.source_id]
        policy_overrides = [item for item in config.intrusion_rule_overrides if item.parent_policy_id == policy.source_id]
        has_relationship = False
        for group in policy_groups:
            memberships = [
                {"rule_id": str(child.get("ruleId") or child.get("id")), "payload": child}
                for child in group.raw_extra.get("rules", [])
                if isinstance(child, dict) and (child.get("ruleId") is not None or child.get("id") is not None)
            ]
            if not memberships:
                intrusion_relationships.append({
                    "policy_id": policy.source_id,
                    "policy_name": policy.name,
                    "rule_group_id": group.source_id,
                    "rule_group_name": group.name,
                    "rule_id": None,
                    "rule_behavior_id": None,
                    "override_id": None,
                })
                has_relationship = True
            for evidence in memberships:
                rule_id = evidence.get("rule_id")
                behavior = next(
                    (
                        item
                        for item in policy_behaviors
                        if (item.rule_id or item.source_id) == rule_id or item.source_id == rule_id
                    ),
                    None,
                )
                intrusion_relationships.append({
                    "policy_id": policy.source_id,
                    "policy_name": policy.name,
                    "rule_group_id": group.source_id,
                    "rule_group_name": group.name,
                    "rule_id": rule_id,
                    "rule_behavior_id": behavior.source_id if behavior else None,
                    "override_id": next(
                        (
                            override.source_id
                            for override in policy_overrides
                            if override.rule_id == rule_id or override.source_id == rule_id
                        ),
                        None,
                    ),
                })
                if behavior:
                    linked_behaviors.add((policy.source_id, behavior.source_id))
                has_relationship = True
        for behavior in policy_behaviors:
            if (policy.source_id, behavior.source_id) in linked_behaviors:
                continue
            evidence = behavior.source_attributes.get("group_membership_evidence", [])
            rule_id = behavior.rule_id or behavior.source_id
            intrusion_relationships.append({
                "policy_id": policy.source_id,
                "policy_name": policy.name,
                "rule_group_id": evidence[0].get("rule_group_id") if evidence else None,
                "rule_group_name": evidence[0].get("rule_group_name") if evidence else None,
                "rule_id": rule_id,
                "rule_behavior_id": behavior.source_id,
                "override_id": next(
                    (
                        override.source_id
                        for override in policy_overrides
                        if override.rule_id == rule_id or override.source_id == behavior.source_id
                    ),
                    None,
                ),
            })
            has_relationship = True
        if not has_relationship:
            intrusion_relationships.append({
                "policy_id": policy.source_id,
                "policy_name": policy.name,
                "rule_group_id": None,
                "rule_group_name": None,
                "rule_id": None,
                "rule_behavior_id": None,
                "override_id": None,
            })
    return intrusion_relationships


def build_acp_relationships(acp_rules: list[Any]) -> tuple[dict[str, Any], ...]:
    return tuple(
        {
            "policy_id": rule.policy_id,
            "policy_name": rule.policy_name,
            "rule_id": rule.source_id,
            "rule_name": rule.name,
            **{key: getattr(rule, key) for key in ACP_REFERENCE_FIELDS},
            "source_zone_refs": rule.source_zones,
            "destination_zone_refs": rule.destination_zones,
            "source_network_refs": rule.source_networks,
            "destination_network_refs": rule.destination_networks,
            "source_port_refs": rule.source_ports,
            "destination_port_refs": rule.destination_ports,
            **{key: getattr(rule, key) for key in ("realm", "time_range", "intrusion_policy", "variable_set", "file_policy")},
        }
        for rule in acp_rules
    )


def build_policy_relationships(config: CiscoFTDConfig) -> tuple[dict[str, Any], ...]:
    policy_links = tuple(
        {
            "policy_id": policy.source_id,
            "policy_name": policy.name,
            **{
                field: getattr(policy, field).model_dump(exclude_none=True)
                for field in (
                    "base_policy",
                    "default_action",
                    "prefilter_policy",
                    "network_analysis_policy",
                    "decryption_policy",
                    "dns_policy",
                    "identity_policy",
                )
                if getattr(policy, field) is not None
            },
        }
        for policy in config.access_control_policies
    )
    assignment_links = tuple(
        {
            "assignment_id": assignment.source_id,
            "policy": assignment.policy.model_dump(exclude_none=True) if assignment.policy else None,
            "targets": [item.model_dump(exclude_none=True) for item in assignment.targets or []],
        }
        for assignment in config.policy_assignments
    )
    return policy_links + assignment_links
