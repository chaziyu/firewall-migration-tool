"""PAN-OS NAT domain section specifications."""

from __future__ import annotations

from fwmigrate.vendors.palo_alto.model.nat.rule import PANNATRule

from ..registry import section_spec
from .rule import extract_nat

SECTIONS = (
    section_spec(
        "nat_rule",
        (("nat", "rules", "entry"),),
        "nat.rules",
        collection_key="nat_rules",
        model_type=PANNATRule,
        members=("from", "to", "source", "destination", "tag"),
        scalar=("service", "disabled", "active-active-device-binding", "nat-type", "to-interface", "description", "group-tag"),
        nested=(
            "source-translation",
            "source-translation/dynamic-ip-and-port",
            "source-translation/persistent-dynamic-ip-and-port",
            "source-translation/dynamic-ip",
            "source-translation/static-ip",
            "destination-translation",
            "dynamic-destination-translation",
            "dynamic-destination-translation/distribution",
            "dynamic-destination-translation/dns-rewrite",
        ),
        field_map={
            "from": "from_zones", "to": "to_zones", "tag": "tags", "group-tag": "group_tag",
            "nat-type": "nat_type", "to-interface": "to_interface",
            "active-active-device-binding": "active_active_device_binding",
            "source-translation": "source_translation",
            "destination-translation": "destination_translation",
            "dynamic-destination-translation": "dynamic_destination_translation",
        },
        extractor=extract_nat,
    ),
)
