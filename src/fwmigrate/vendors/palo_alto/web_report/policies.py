from __future__ import annotations

from collections import defaultdict
from typing import Any

from fwmigrate.source_reporting.address_presentation import address_object_id

from ..identity import source_identity
from .scopes import _scope_id


def rule_rows(items, *, source_row):
    positions = defaultdict(int)
    for item in items:
        scope_id = _scope_id(item.scope)
        key = (scope_id, item.rulebase_position)
        positions[key] += 1
        # Keep the old API alias; the UI uses source_order and rule_uuid instead.
        row = source_row(item)
        row["policy_id"] = item.source_order
        row["rule_order"] = positions[key]
        row["rule_uuid"] = item.raw_extra.get("@attributes", {}).get("uuid")
        yield row


def build_policy_rows(*, config, rule_rows) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for row in rule_rows(config.security_rules):
        row["object_id"] = address_object_id(
            ("palo_alto", "policy", *row["source_identity"])
        )
        row["source_interfaces"] = row["from_zones"]
        row["destination_interfaces"] = row["to_zones"]
        row["source_addresses"] = row["source"]
        row["destination_addresses"] = row["destination"]
        row["services"] = row["service"]
        rows.append(row)
    return rows


def build_nat_rows(config, rule_rows):
    nat_rows = []
    for item, row in zip(config.nat_rules, rule_rows(config.nat_rules)):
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
        nat_rows.append(
            {
                "object_id": address_object_id(
                    ("palo_alto", "nat", *source_identity(item))
                ),
                **row,
                "policy_name": item.name,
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
