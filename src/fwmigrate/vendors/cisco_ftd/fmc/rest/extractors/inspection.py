"""Intrusion, file, decryption, DNS, prefilter, network-analysis, and identity policy extractors."""

from __future__ import annotations

from typing import Any

from fwmigrate.sanitization.secret_redaction import sanitize_source_attributes

from ....model import (
    CiscoFTDDNSPolicy,
    CiscoFTDDNSRule,
    CiscoFTDDecryptionPolicy,
    CiscoFTDDecryptionRule,
    CiscoFTDFilePolicy,
    CiscoFTDFileRule,
    CiscoFTDIdentityPolicy,
    CiscoFTDInspectorConfig,
    CiscoFTDInspectorOverrideConfig,
    CiscoFTDIntrusionPolicy,
    CiscoFTDIntrusionRuleBehavior,
    CiscoFTDIntrusionRuleGroup,
    CiscoFTDIntrusionRuleOverride,
    CiscoFTDNetworkAnalysisPolicy,
    CiscoFTDPrefilterDefaultAction,
    CiscoFTDPrefilterPolicy,
    CiscoFTDPrefilterRule,
)
from .context_imports import FMCParsingContext, items_of, ref_field, reference, refs, refs_field


def _adapt_inspection_rule(
    ctx: FMCParsingContext,
    item: dict,
    index: int,
    policy: dict,
    cls,
    fields: dict[str, tuple[str, ...]],
    source_path: str,
    rule_family: str | None = None,
):
    metadata = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
    position = item.get("position", item.get("order", metadata.get("ruleIndex")))
    values = {
        "parent_policy_id": str(policy["id"]) if policy.get("id") is not None else None,
        "parent_policy_name": policy.get("name"),
        "position": position,
        "collection_order": index,
    }
    explicit = ["position"] if "position" in item or "order" in item or "ruleIndex" in metadata else []
    explicit.append("collection_order")
    invalid_reference_keys = set()
    for target, keys in fields.items():
        matched = [key for key in keys if key in item]
        if not matched:
            continue
        raw_values = [item[key] for key in matched]
        parsed_refs = (
            [refs(value) for value in raw_values]
            if target
            in {
                "source_networks",
                "destination_networks",
                "source_ports",
                "destination_ports",
                "certificates",
                "source_zones",
                "destination_zones",
                "vlan_tags",
                "lists_feeds",
                "networks",
            }
            else None
        )
        if parsed_refs is not None and any(value is None for value in parsed_refs):
            invalid_reference_keys.update(matched)
            continue
        values[target] = (
            [ref for value in parsed_refs for ref in value]
            if parsed_refs is not None
            else raw_values[0]
            if len(raw_values) == 1
            else raw_values
        )
        explicit.append(target)
    used = {key for keys in fields.values() for key in keys}
    used.update(("id", "name", "position", "order"))
    raw_extra = {key: value for key, value in item.items() if key not in used or key in invalid_reference_keys}
    if "ruleIndex" in metadata:
        raw_extra["metadata"] = {key: value for key, value in metadata.items() if key != "ruleIndex"}
        if not raw_extra["metadata"]:
            raw_extra.pop("metadata")
    source_attributes = {
        "parent_policy_id": values["parent_policy_id"],
        "parent_policy_name": values["parent_policy_name"],
    }
    if rule_family is not None:
        source_attributes["rule_family"] = rule_family
    return ctx.record(
        item,
        index,
        cls,
        source_path=source_path,
        parent_keys=(str(policy["id"]),) if policy.get("id") is not None else (),
        **values,
        explicit_fields=explicit,
        source_attributes=source_attributes,
        raw_extra=sanitize_source_attributes(raw_extra),
    )


def _adapt_inspection_policy(
    ctx: FMCParsingContext,
    item: dict,
    index: int,
    cls,
    child_cls,
    child_keys: tuple[str, ...],
    fields: dict[str, tuple[str, ...]],
    policy_fields: dict[str, tuple[str, ...]],
    *,
    child_collections: tuple[tuple[str, str, str | None], ...] | None = None,
    collection_family: str | None = None,
):
    values: dict[str, Any] = {}
    explicit: list[str] = []
    for target, keys in policy_fields.items():
        key = next((key for key in keys if key in item), None)
        if key is not None:
            values[target] = ref_field(item, key) if target == "decryption_policy" else item[key]
            explicit.append(target)
    selected_key = next((key for key in child_keys if key in item), None)
    collections = child_collections
    if collections is None:
        collections = ((selected_key, "rules", None),) if selected_key else ()
    used_child_keys = set()
    for source_key, target_field, rule_family in collections:
        if source_key not in item or not isinstance(item[source_key], list):
            continue
        used_child_keys.add(source_key)
        children = [
            _adapt_inspection_rule(
                ctx,
                child,
                child_index,
                item,
                child_cls,
                fields,
                source_path=(
                    f"objects/{collection_family}/{source_key}"
                    if collection_family
                    else f"objects/inspection_policies/{source_key}"
                ),
                rule_family=rule_family,
            )
            for child_index, child in enumerate(item[source_key], 1)
            if isinstance(child, dict)
        ]
        part = next(
            (
                part
                for part in ctx.collection_metadata.parts
                if collection_family
                and item.get("id") is not None
                and part.name == f"{collection_family}/{item['id']}/{source_key}"
            ),
            None,
        )
        if ctx.collection_provided and not children and (part is None or part.status == "FAILED"):
            values[target_field] = None
        else:
            values[target_field] = children
            explicit.append(target_field)
    used = {key for keys in policy_fields.values() for key in keys}
    used.update(used_child_keys)
    values["explicit_fields"] = explicit
    return ctx.record(
        item,
        index,
        cls,
        source_path=f"objects/{collection_family}" if collection_family else "objects/inspection_policies",
        **values,
        raw_extra=sanitize_source_attributes({key: value for key, value in item.items() if key not in used}),
    )


def _adapt_intrusion_policy(ctx: FMCParsingContext, item: dict, index: int) -> CiscoFTDIntrusionPolicy:
    fields = {
        "description": ("description",),
        "variable_set": ("variableSet",),
        "base_policy": ("basePolicy", "baseIntrusionPolicy"),
        "snort_version": ("snortVersion",),
    }
    values = {
        target: reference(item[key]) if target in {"variable_set", "base_policy"} else item[key]
        for target, keys in fields.items()
        if (key := next((key for key in keys if key in item), None)) is not None
    }
    values["explicit_fields"] = [target for target, keys in fields.items() if any(key in item for key in keys)]
    return ctx.record(
        item,
        index,
        CiscoFTDIntrusionPolicy,
        source_path="objects/intrusionpolicies",
        **values,
    )


def _typed_child_records(ctx: FMCParsingContext, family: str, keys: tuple[tuple[str, type], ...]) -> dict[str, list]:
    result = {key: [] for key, _ in keys}
    for parent in items_of(ctx.objects.get(family)):
        ownership = {
            "parent_policy_id": parent.get("id"),
            "parent_policy_name": parent.get("name"),
            "parent_policy_type": family,
        }
        for key, cls in keys:
            for index, item in enumerate(items_of(parent.get(key)), 1):
                values = {}
                if cls is CiscoFTDPrefilterRule:
                    values.update(
                        position=item.get("position", item.get("order")),
                        action=item.get("action"),
                        conditions=sanitize_source_attributes(item.get("conditions")) if "conditions" in item else None,
                        references=refs_field(item, "references", "interfaces", "networks"),
                    )
                result[key].append(
                ctx.record(
                    item,
                    index,
                    cls,
                    source_path=f"objects/{family}/{key}",
                    parent_keys=(str(parent["id"]),) if parent.get("id") is not None else (),
                    **values,
                    source_attributes={**ownership, "resource_type": key},
                )
                )
    return result


def extract_inspection(ctx: FMCParsingContext) -> dict[str, list]:
    objects = ctx.objects
    intrusion_policies = [
        _adapt_intrusion_policy(ctx, item, index)
        for index, item in enumerate(objects.get("intrusionpolicies", []), 1)
    ]
    intrusion_rule_groups = []
    intrusion_rule_behaviors = []
    intrusion_rule_overrides = []
    for policy in objects.get("intrusionpolicies", []):
        policy_id = str(policy.get("id")) if policy.get("id") is not None else None
        policy_name = policy.get("name")
        for group_index, group in enumerate(items_of(policy.get("rule_groups")), 1):
            intrusion_rule_groups.append(
                ctx.record(
                    group,
                    group_index,
                    CiscoFTDIntrusionRuleGroup,
                    source_path="objects/intrusionpolicies/rule_groups",
                    parent_keys=(policy_id,) if policy_id else (),
                    parent_policy_id=policy_id,
                    parent_policy_name=policy_name,
                    description=group.get("description"),
                    explicit_fields=[field for field in ("description",) if field in group],
                    source_attributes={"parent_policy_id": policy_id, "parent_policy_name": policy_name},
                )
            )
        for rule_index, item in enumerate(items_of(policy.get("rules")), 1):
            values = {field: item[field] for field in ("state", "action", "enabled") if field in item}
            values.update(
                parent_policy_id=policy_id,
                parent_policy_name=policy_name,
                rule_id=str(item["ruleId"]) if item.get("ruleId") is not None else None,
                explicit_fields=[*values.keys(), *(["rule_id"] if "ruleId" in item else [])],
                source_attributes={"parent_policy_id": policy_id, "parent_policy_name": policy_name},
            )
            intrusion_rule_behaviors.append(ctx.record(
                item,
                rule_index,
                CiscoFTDIntrusionRuleBehavior,
                source_path="objects/intrusionpolicies/rules",
                parent_keys=(policy_id,) if policy_id else (),
                **values,
            ))
        for override_index, item in enumerate(items_of(policy.get("overrides")), 1):
            values = {field: item[key] for field, key in (("state", "state"), ("action", "action")) if key in item}
            if item.get("ruleId") is not None:
                values["rule_id"] = str(item["ruleId"])
            rule_reference = ref_field(item, "ruleReference")
            if rule_reference is not None:
                values["rule_reference"] = rule_reference
            values.update(
                parent_policy_id=policy_id,
                parent_policy_name=policy_name,
                explicit_fields=list(values),
                source_attributes={"parent_policy_id": policy_id, "parent_policy_name": policy_name},
            )
            intrusion_rule_overrides.append(ctx.record(
                item,
                override_index,
                CiscoFTDIntrusionRuleOverride,
                source_path="objects/intrusionpolicies/overrides",
                parent_keys=(policy_id,) if policy_id else (),
                **values,
            ))

    file_rule_fields = {
        "enabled": ("enabled", "isEnabled"),
        "action": ("action",),
        "application_protocols": ("protocol", "applicationProtocols", "applicationProtocol"),
        "transfer_direction": ("direction", "transferDirection"),
        "file_types": ("fileTypes", "types"),
        "malware_inspection": ("analysis", "malwareInspection", "inspectMalware", "malware"),
        "file_store": ("storeFiles", "fileStore"),
    }
    decryption_rule_fields = {
        "enabled": ("enabled", "isEnabled"),
        "action": ("ruleAction", "action"),
        "source_networks": ("sourceNetworks", "sourceNetwork"),
        "destination_networks": ("destinationNetworks", "destinationNetwork"),
        "source_ports": ("sourcePorts", "sourcePort"),
        "destination_ports": ("destinationPorts", "destinationPort"),
        "certificates": ("decryptionCerts", "externalCertificates", "certificates", "certificate", "certificateAuthority"),
        "tls_conditions": ("tlsVersions", "tlsConditions", "tlsCondition"),
        "certificate_status_conditions": ("certStatuses", "certificateStatusConditions", "certificateStatus"),
    }
    dns_rule_fields = {
        "enabled": ("enabled", "isEnabled"),
        "action": ("ruleAction", "action"),
        "source_zones": ("sourceZones", "sourceZone"),
        "destination_zones": ("destinationZones", "destinationZone"),
        "source_networks": ("sourceNetworks", "sourceNetwork"),
        "destination_networks": ("destinationNetworks", "destinationNetwork"),
        "networks": ("networks",),
        "vlan_tags": ("vlanTags", "vlans"),
        "lists_feeds": ("dnsLists", "dnsFeeds", "securityIntelligenceLists", "lists", "feeds", "urlLists", "ipLists", "urlFeeds"),
    }
    file_policies = [
        _adapt_inspection_policy(
            ctx,
            item,
            index,
            CiscoFTDFilePolicy,
            CiscoFTDFileRule,
            ("rules", "filerules", "filepolicyrules"),
            file_rule_fields,
            {"description": ("description",)},
            collection_family="filepolicies",
        )
        for index, item in enumerate(objects.get("filepolicies", []), 1)
    ]
    decryption_policies = [
        _adapt_inspection_policy(
            ctx,
            item,
            index,
            CiscoFTDDecryptionPolicy,
            CiscoFTDDecryptionRule,
            ("rules", "decryptionpolicyrules"),
            decryption_rule_fields,
            {
                "description": ("description",),
                "default_action": ("defaultAction",),
                "undecryptable_action": ("undecryptableActions", "undecryptableAction", "undecryptableTrafficAction"),
                "advanced_settings": ("advancedOptions", "advancedSettings"),
            },
            collection_family="decryptionpolicies",
        )
        for index, item in enumerate(objects.get("decryptionpolicies", []), 1)
    ]
    dns_policies = [
        _adapt_inspection_policy(
            ctx,
            item,
            index,
            CiscoFTDDNSPolicy,
            CiscoFTDDNSRule,
            ("rules", "block_rules"),
            dns_rule_fields,
            {
                "description": ("description",),
                "default_action": ("defaultAction",),
                "umbrella_settings": ("umbrellaSettings", "umbrella"),
            },
            child_collections=(("rules", "rules", "allowdnsrules"), ("block_rules", "block_rules", "blockdnsrules")),
            collection_family="dnspolicies",
        )
        for index, item in enumerate(objects.get("dnspolicies", []), 1)
    ]

    prefilter_children = _typed_child_records(
        ctx, "prefilterpolicies", (("rules", CiscoFTDPrefilterRule), ("default_actions", CiscoFTDPrefilterDefaultAction))
    )
    network_analysis_children = _typed_child_records(
        ctx,
        "networkanalysispolicies",
        (("inspectorconfigs", CiscoFTDInspectorConfig), ("inspectoroverrideconfigs", CiscoFTDInspectorOverrideConfig)),
    )
    return {
        "intrusion_policies": intrusion_policies,
        "intrusion_rule_groups": intrusion_rule_groups,
        "intrusion_rule_behaviors": intrusion_rule_behaviors,
        "intrusion_rule_overrides": intrusion_rule_overrides,
        "file_policies": file_policies,
        "decryption_policies": decryption_policies,
        "dns_policies": dns_policies,
        "prefilter_policies": ctx.object_records("prefilterpolicies", CiscoFTDPrefilterPolicy),
        "prefilter_rules": prefilter_children["rules"],
        "prefilter_default_actions": prefilter_children["default_actions"],
        "network_analysis_policies": ctx.object_records("networkanalysispolicies", CiscoFTDNetworkAnalysisPolicy),
        "inspector_configs": network_analysis_children["inspectorconfigs"],
        "inspector_override_configs": network_analysis_children["inspectoroverrideconfigs"],
        "identity_policies": ctx.object_records("identitypolicies", CiscoFTDIdentityPolicy),
    }
