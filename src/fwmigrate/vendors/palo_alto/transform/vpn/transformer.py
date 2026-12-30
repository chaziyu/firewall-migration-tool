"""Unified PAN-OS VPN semantic transformer."""

from __future__ import annotations

from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
from .crypto import derive_ike_crypto_profiles, derive_ipsec_crypto_profiles
from .globalprotect import derive_globalprotect
from .ike import derive_ike_gateways
from .ipsec import derive_ipsec_tunnels
from .models import PANVPNTransformResult


def transform_vpn(config: PANOSConfig) -> PANVPNTransformResult:
    """Derive typed IKE, IPsec, crypto, and GlobalProtect semantics."""
    return PANVPNTransformResult(
        ike_gateways=derive_ike_gateways(config.vpn.ike_gateways),
        ipsec_tunnels=derive_ipsec_tunnels(config.vpn.ipsec_tunnels),
        ike_crypto_profiles=derive_ike_crypto_profiles(config.vpn.ike_crypto_profiles),
        ipsec_crypto_profiles=derive_ipsec_crypto_profiles(config.vpn.ipsec_crypto_profiles),
        globalprotect=derive_globalprotect(
            config.vpn.globalprotect_portals,
            config.vpn.globalprotect_gateways,
        ),
    )


__all__ = ["transform_vpn"]
