from __future__ import annotations

from pydantic import BaseModel, Field

from .globalprotect import (
    PANGlobalProtectAppCryptoProfile,
    PANGlobalProtectClientlessApp,
    PANGlobalProtectClientlessAppGroup,
    PANGlobalProtectGateway,
    PANGlobalProtectMDM,
    PANGlobalProtectPortal,
    PANGlobalProtectTunnelBinding,
)
from .ike import PANIKECryptoProfile, PANIKEGateway
from .ipsec import PANIPsecCryptoProfile, PANIPsecTunnel


class PANVPNConfig(BaseModel):
    """Aggregate of extracted PAN-OS VPN and GlobalProtect domain source models."""

    ike_gateways: list[PANIKEGateway] = Field(default_factory=list)
    ike_crypto_profiles: list[PANIKECryptoProfile] = Field(default_factory=list)
    ipsec_crypto_profiles: list[PANIPsecCryptoProfile] = Field(default_factory=list)
    ipsec_tunnels: list[PANIPsecTunnel] = Field(default_factory=list)
    globalprotect_portals: list[PANGlobalProtectPortal] = Field(default_factory=list)
    globalprotect_gateways: list[PANGlobalProtectGateway] = Field(default_factory=list)
    globalprotect_tunnel_bindings: list[PANGlobalProtectTunnelBinding] = Field(default_factory=list)
    globalprotect_clientless_apps: list[PANGlobalProtectClientlessApp] = Field(default_factory=list)
    globalprotect_clientless_app_groups: list[PANGlobalProtectClientlessAppGroup] = Field(default_factory=list)
    globalprotect_mdms: list[PANGlobalProtectMDM] = Field(default_factory=list)
    globalprotect_app_crypto_profiles: list[PANGlobalProtectAppCryptoProfile] = Field(default_factory=list)
