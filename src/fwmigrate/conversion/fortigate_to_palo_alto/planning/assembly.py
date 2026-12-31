"""Assemble pair-native planning units in one place."""

from ..models import PANMigrationPlan
from ..vpn_retirement import apply_vpn_retirement
from .vpn import attach_vpn_interfaces


def assemble_plan(parts, config, derived, options, *, scope="full"):
    """Combine native units before target validation and rendering."""
    fields = {
        "addresses": ("addresses", "addresses"), "address_groups": ("addresses", "address_groups"),
        "services": ("services", "services"), "service_groups": ("services", "service_groups"),
        "schedules": ("schedules", "schedules"), "interfaces": ("topology", "interfaces"),
        "zones": ("topology", "zones"), "management_profiles": ("topology", "management_profiles"),
        "target_zone_references": ("topology", "target_zone_references"),
        "static_routes": ("routing", "static_routes"), "nat_rules": ("nat", "nat_rules"),
        "security_rules": ("policies", "security_rules"), "dhcp_servers": ("dhcp", "dhcp_servers"),
        "ike_crypto_profiles": ("vpn", "ike_crypto_profiles"),
        "ipsec_crypto_profiles": ("vpn", "ipsec_crypto_profiles"),
        "ike_gateways": ("vpn", "ike_gateways"), "ipsec_tunnels": ("vpn", "ipsec_tunnels"),
    }
    values = {name: tuple(parts.get(family, {}).get(key, ())) for name, (family, key) in fields.items()}
    values["issues"] = tuple(issue for part in parts.values() for issue in part.get("issues", ()))
    plan = PANMigrationPlan(**values)
    if scope == "full":
        plan = attach_vpn_interfaces(plan, config, options)
        plan = apply_vpn_retirement(plan, config, derived)
    return plan
