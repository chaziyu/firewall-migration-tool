"""Network domain validation rules (interfaces, zones, SD-WAN, DHCP)."""

from __future__ import annotations

from ...identity import source_identity
from ..collector import PANValidationCollector
from ..common.constraints import validate_interface_address
from ..common.identity import check_duplicate_names
from ..context import PANValidationContext


def validate_network(context: PANValidationContext, collector: PANValidationCollector) -> None:
    net = context.config.network
    for family, items in (
        ("zone", net.zones),
        ("interface", net.interfaces),
        ("interface-unit", net.interface_units),
        ("interface-management-profile", net.management_profiles),
        ("dhcp-server", net.dhcp_servers),
        ("sdwan-interface-profile", net.sdwan_interface_profiles),
        ("sdwan-path-quality-profile", net.sdwan_path_quality_profiles),
        ("sdwan-traffic-distribution-profile", net.sdwan_traffic_distribution_profiles),
        ("sdwan-saas-quality-profile", net.sdwan_saas_quality_profiles),
        ("sdwan-error-correction-profile", net.sdwan_error_correction_profiles),
        ("sdwan-rule", net.sdwan_rules),
        ("zone-protection-profile", net.zone_protection_profiles),
        ("bfd-profile", net.bfd_profiles),
    ):
        check_duplicate_names(collector, family, items)

    for item in (*net.interfaces, *net.interface_units):
        item_id = source_identity(item)
        for value in getattr(item, "ipv4_addresses", ()) or ():
            if (item_id, "ipv4_addresses", value) not in context.network_address_references and not validate_interface_address(value, 4):
                collector.add(
                    "error",
                    "interface",
                    f"malformed IPv4 address: {value!r}",
                    item,
                    "ipv4_addresses",
                    code="PAN_INVALID_ADDRESS",
                    evidence=value,
                )
        for value in getattr(item, "ipv6_addresses", ()) or ():
            text = value if isinstance(value, str) else getattr(value, "address", None)
            if text and not validate_interface_address(text, 6):
                collector.add(
                    "error",
                    "interface",
                    f"malformed IPv6 address: {text!r}",
                    item,
                    "ipv6_addresses",
                    code="PAN_INVALID_ADDRESS",
                    evidence=text,
                )


__all__ = ["validate_network"]
