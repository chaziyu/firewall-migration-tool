"""PAN-OS VPN transformation package."""

from __future__ import annotations

from .crypto import derive_ike_crypto_profiles, derive_ipsec_crypto_profiles
from .globalprotect import derive_globalprotect
from .ike import derive_ike_gateways
from .ipsec import derive_ipsec_tunnels
from .models import (
    PANCryptoProposalSemantics,
    PANGlobalProtectSemantics,
    PANIKEGatewaySemantics,
    PANIPsecTunnelSemantics,
    PANProxyIDSemantics,
    PANVPNTransformResult,
)
from .transformer import transform_vpn

__all__ = [
    "PANCryptoProposalSemantics",
    "PANGlobalProtectSemantics",
    "PANIKEGatewaySemantics",
    "PANIPsecTunnelSemantics",
    "PANProxyIDSemantics",
    "PANVPNTransformResult",
    "derive_globalprotect",
    "derive_ike_crypto_profiles",
    "derive_ike_gateways",
    "derive_ipsec_crypto_profiles",
    "derive_ipsec_tunnels",
    "transform_vpn",
]
