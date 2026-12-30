"""NAT policy and NAT rule extractors for Cisco FMC."""

from __future__ import annotations

from ....model import CiscoFTDAutoNATRule, CiscoFTDManualNATRule, CiscoFTDNATPolicy
from .context_imports import FMCParsingContext, items_of, reference


def extract_nat(ctx: FMCParsingContext) -> dict[str, list]:
    nat_policies = []
    for policy_index, policy in enumerate(items_of(ctx.payload.get("nat_policies")), 1):
        ownership = {"policy_id": policy.get("id"), "policy_name": policy.get("name")}

        def common_rule(item: dict, rule_index: int, rule_section: str | None = None):
            section = item["section"] if "section" in item else rule_section
            return dict(
                source_interface=reference(item["sourceInterface"])
                if "sourceInterface" in item and item["sourceInterface"] is not None
                else None,
                destination_interface=reference(item["destinationInterface"])
                if "destinationInterface" in item and item["destinationInterface"] is not None
                else None,
                nat_type=item.get("natType"),
                enabled=item.get("enabled"),
                section=section,
                position=item.get("position", item.get("order")),
                observed_collection_order=rule_index,
                explicit_fields=[
                    field
                    for field, present in (
                        ("source_interface", "sourceInterface" in item),
                        ("destination_interface", "destinationInterface" in item),
                        ("nat_type", "natType" in item),
                        ("enabled", "enabled" in item),
                        ("section", "section" in item),
                        ("position", "position" in item or "order" in item),
                    )
                    if present
                ],
                source_attributes={**ownership, "observed_collection_order": rule_index},
            )

        def manual_rules(key: str, section: str | None = None):
            if key not in policy:
                return None
            parsed = []
            for rule_index, item in enumerate(items_of(policy.get(key)), 1):
                values = common_rule(item, rule_index, section)
                actual_section = values.pop("section")
                # Collection membership establishes before/after; unknown generic manual sections stay unknown.
                if section is None and not actual_section:
                    values["section"] = None
                else:
                    values["section"] = actual_section
                values.update(
                    original_source=item.get("originalSource", item.get("source")),
                    translated_source=item.get("translatedSource"),
                    original_destination=item.get("originalDestination", item.get("destination")),
                    translated_destination=item.get("translatedDestination"),
                    original_source_port=item.get("originalSourcePort"),
                    translated_source_port=item.get("translatedSourcePort"),
                    original_destination_port=item.get("originalDestinationPort"),
                    translated_destination_port=item.get("translatedDestinationPort"),
                    original_source_service=item.get("originalSourceService"),
                    translated_source_service=item.get("translatedSourceService"),
                    original_destination_service=item.get("originalDestinationService"),
                    translated_destination_service=item.get("translatedDestinationService"),
                    identity_nat=item.get("identityNat"),
                    interface_pat=item.get("interfacePat"),
                    dns=item.get("dns"),
                    route_lookup=item.get("routeLookup"),
                    no_proxy_arp=item.get("noProxyArp"),
                    proxy_arp=item.get("proxyArp"),
                )
                values["explicit_fields"].extend(
                    field
                    for field, present in (
                        ("original_source", "originalSource" in item or "source" in item),
                        ("translated_source", "translatedSource" in item),
                        ("original_destination", "originalDestination" in item or "destination" in item),
                        ("translated_destination", "translatedDestination" in item),
                        ("original_source_port", "originalSourcePort" in item),
                        ("translated_source_port", "translatedSourcePort" in item),
                        ("original_destination_port", "originalDestinationPort" in item),
                        ("translated_destination_port", "translatedDestinationPort" in item),
                        ("original_source_service", "originalSourceService" in item),
                        ("translated_source_service", "translatedSourceService" in item),
                        ("original_destination_service", "originalDestinationService" in item),
                        ("translated_destination_service", "translatedDestinationService" in item),
                        ("identity_nat", "identityNat" in item),
                        ("interface_pat", "interfacePat" in item),
                        ("dns", "dns" in item),
                        ("route_lookup", "routeLookup" in item),
                        ("no_proxy_arp", "noProxyArp" in item),
                        ("proxy_arp", "proxyArp" in item),
                    )
                    if present
                )
                parsed.append(ctx.record(
                    item,
                    rule_index,
                    CiscoFTDManualNATRule,
                    source_path=f"nat_policies/{key}",
                    parent_keys=(str(policy["id"]),) if policy.get("id") is not None else (),
                    **values,
                ))
            return parsed

        auto_rules = []
        for rule_index, item in enumerate(items_of(policy.get("auto_rules")), 1):
            values = common_rule(item, rule_index)
            values.pop("section", None)
            values["explicit_fields"] = [field for field in values["explicit_fields"] if field != "section"]
            original_network = item.get("originalNetwork")
            values["explicit_fields"].extend(
                field
                for field, present in (
                    ("original_network", "originalNetwork" in item),
                    ("translated_network", "translatedNetwork" in item),
                    ("owning_network", "originalNetwork" in item),
                    ("interface_pat", "interfaceInTranslatedNetwork" in item or "interfacePat" in item),
                    ("identity_nat", "identityNat" in item),
                    ("dns", "dns" in item),
                    ("route_lookup", "routeLookup" in item),
                    ("no_proxy_arp", "noProxyArp" in item),
                    ("proxy_arp", "proxyArp" in item),
                )
                if present
            )
            auto_rules.append(
                ctx.record(
                    item,
                    rule_index,
                    CiscoFTDAutoNATRule,
                    source_path="nat_policies/auto_rules",
                    parent_keys=(str(policy["id"]),) if policy.get("id") is not None else (),
                    **values,
                    original_network=original_network,
                    translated_network=item.get("translatedNetwork"),
                    owning_network=item.get("originalNetwork"),
                    interface_pat=item.get("interfaceInTranslatedNetwork", item.get("interfacePat")),
                    identity_nat=item.get("identityNat"),
                    dns=item.get("dns"),
                    route_lookup=item.get("routeLookup"),
                    no_proxy_arp=item.get("noProxyArp"),
                    proxy_arp=item.get("proxyArp"),
                )
            )

        before = manual_rules("manual_rules_before_auto", "BEFORE_AUTO")
        unclassified = manual_rules("manual_rules")
        after = manual_rules("manual_rules_after_auto", "AFTER_AUTO")
        if unclassified is not None:
            def normalized_section(rule):
                value = rule.section
                return value.casefold().replace("_", "") if isinstance(value, str) else None

            before = (before or []) + [rule for rule in unclassified if normalized_section(rule) == "beforeauto"]
            after = (after or []) + [rule for rule in unclassified if normalized_section(rule) == "afterauto"]
            unclassified = [
                rule for rule in unclassified if normalized_section(rule) not in {"beforeauto", "afterauto"}
            ]
        nat_policies.append(
            ctx.record(
                policy,
                policy_index,
                CiscoFTDNATPolicy,
                source_path="nat_policies",
                manual_rules_before_auto=before,
                auto_rules=auto_rules if "auto_rules" in policy else None,
                manual_rules_after_auto=after,
                unclassified_manual_rules=unclassified,
            )
        )
    return {"nat_policies": nat_policies}
