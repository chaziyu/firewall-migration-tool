from __future__ import annotations

from typing import Any

from fwmigrate.source_reporting.address_presentation import address_object_id
from fwmigrate.source_reporting.cell_values import match_conditions_text

from ..identity import source_identity
from ..relationships.ordering import effective_order_index, reported_effective_order, rule_positions


def rule_rows(items, *, source_row):
    for item, position in rule_positions(items):
        # Keep the old API alias; the UI uses source_order and rule_uuid instead.
        row = source_row(item)
        row["policy_id"] = item.source_order
        row["rule_order"] = position
        row["rule_uuid"] = item.raw_extra.get("@attributes", {}).get("uuid")
        yield row


def _match_conditions(item):
    conditions = []
    for key, label in (("source_user", "Users"), ("category", "URL categories"),
                       ("source_hip", "Source HIP"), ("destination_hip", "Destination HIP"),
                       ("hip_profiles", "HIP profiles"), ("saas_user_list", "SaaS users"),
                       ("saas_tenant_list", "SaaS tenants")):
        values = [value for value in getattr(item, key) or () if value.strip().lower() not in {"", "any", "all"}]
        if values:
            conditions.append((label, values))
    if item.schedule and item.schedule.lower() not in {"none", "always"}:
        conditions.append(("Schedule", item.schedule))
    if item.rule_type and item.rule_type.lower() != "universal":
        conditions.append(("Rule type", item.rule_type))
    for key, label in (("negate_source", "Source negate"), ("negate_destination", "Destination negate")):
        value = getattr(item, key)
        if value and value.lower() not in {"no", "false", "disable", "disabled", "0"}:
            conditions.append((label, value))
    target = item.target
    if target is not None:
        devices = [f"{device.name or 'Unnamed device'}" + (f" ({', '.join(device.vsys)})" if device.vsys else "")
                   for device in target.devices or ()]
        details = ([f"Devices: {', '.join(devices)}"] if devices else [])
        if target.tags:
            details.append(f"Tags: {', '.join(target.tags)}")
        if target.negate is not None:
            details.append(f"Negate: {target.negate}")
        if target.raw_extra or any(device.raw_extra for device in target.devices or ()):
            details.append("Additional target evidence")
        conditions.append(("Target", "; ".join(details) if details else "configured"))
    return match_conditions_text(conditions)


def build_policy_rows(*, config, rule_rows, relationships) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    order = effective_order_index(relationships.policy_order)
    for item, row in zip(config.firewall.security_rules, rule_rows(config.firewall.security_rules)):
        row["object_id"] = address_object_id(
            ("palo_alto", "policy", *row["source_identity"])
        )
        row["source_interfaces"] = row["from_zones"]
        row["destination_interfaces"] = row["to_zones"]
        row["source_addresses"] = row["source"]
        row["destination_addresses"] = row["destination"]
        row["services"] = row["service"]
        row["effective_order"] = reported_effective_order(item, order, "security")
        row["match_conditions"] = _match_conditions(item)
        rows.append(row)
    return rows


def build_nat_rows(config, rule_rows, relationships, transformations):
    nat_rows = []
    order = effective_order_index(relationships.nat_order)
    semantics = {
        (item.source_path, item.name, item.source_order): item
        for item in transformations.nat
    }
    for item, row in zip(config.nat.rules, rule_rows(config.nat.rules)):
        source_translation = item.source_translation
        translated_addresses = []
        if source_translation is not None:
            translated_addresses.extend(
                getattr(source_translation, "translated_addresses", None) or ()
            )
            translated_address = getattr(source_translation, "translated_address", None)
            if translated_address:
                translated_addresses.append(translated_address)
        if (
            item.destination_translation
            and item.destination_translation.translated_address
        ):
            translated_addresses.append(item.destination_translation.translated_address)
        if item.dynamic_destination_translation:
            translated_addresses.extend(
                item.dynamic_destination_translation.translated_addresses or ()
            )
        translation_type = (
            getattr(source_translation, "translation_type", None)
            or (
                "dynamic-destination-translation"
                if item.dynamic_destination_translation
                else None
            )
            or ("destination-translation" if item.destination_translation else None)
            or item.nat_type
        )
        source_details = []
        if source_translation is not None:
            source_details = [getattr(source_translation, 'translation_type', None) or 'Configured']
            for field, label in (("translated_addresses", "Addresses"), ("translated_address", "Address"),
                                 ("interface", "Interface"), ("ip", "Interface IP"), ("bi_directional", "Bi-directional")):
                value = getattr(source_translation, field, None)
                if value is not None and value != []:
                    source_details.append(f"{label}: {', '.join(value) if isinstance(value, list) else value}")
        destination_details = []
        for label, translation in (("Static", item.destination_translation), ("Dynamic", item.dynamic_destination_translation)):
            if translation is None:
                continue
            details = [label]
            for field, field_label in (("translated_address", "Address"), ("translated_addresses", "Addresses"),
                                       ("translated_port", "Port"), ("distribution", "Distribution")):
                value = getattr(translation, field, None)
                if value is not None and value != []:
                    details.append(f"{field_label}: {', '.join(value) if isinstance(value, list) else value}")
            destination_details.append('; '.join(details))
        nat_rows.append(
            {
                "object_id": address_object_id(
                    ("palo_alto", "nat", *source_identity(item))
                ),
                **row,
                "policy_name": item.name,
                "effective_order": reported_effective_order(item, order, "nat"),
                "semantic_source_translation_mode": getattr(
                    semantics.get((item.source_path, item.name, item.source_order)),
                    "source_translation_mode",
                    None,
                ),
                "semantic_destination_translation_mode": getattr(
                    semantics.get((item.source_path, item.name, item.source_order)),
                    "destination_translation_mode",
                    None,
                ),
                "source_translation_display": "; ".join(source_details) or None,
                "destination_translation_display": "; ".join(destination_details) or None,
                "source_addresses": item.source,
                "destination_addresses": item.destination,
                "translation_type": translation_type,
                "nat_type": item.nat_type,
                "translated_addresses": translated_addresses,
                "source_translation_interface": getattr(
                    source_translation, "interface", None
                ),
                "source_translation_ip": getattr(source_translation, "ip", None),
                "egress_interfaces": [item.to_interface]
                if item.to_interface
                else item.to_zones,
            }
        )
    return nat_rows
