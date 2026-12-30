"""Typed semantic models for PAN-OS IKE, IPsec, crypto, and GlobalProtect VPN."""

from __future__ import annotations

from dataclasses import dataclass

from fwmigrate.vendors.palo_alto.model.common.scope import PANSourceScope


@dataclass(frozen=True, slots=True)
class PANCryptoProposalSemantics:
    name: str | None
    kind: str
    source_scope: PANSourceScope | None
    source_path: str
    protocols: tuple[str, ...] = ()
    encryption: tuple[str, ...] = ()
    authentication: tuple[str, ...] = ()
    dh_groups: tuple[str, ...] = ()
    lifetime_value: str | None = None
    lifetime_unit: str | None = None


@dataclass(frozen=True, slots=True)
class PANIKEGatewaySemantics:
    name: str | None
    source_scope: PANSourceScope | None
    source_path: str
    ike_version: str | None = None
    local_interface: str | None = None
    peer_address_type: str | None = None
    peer_address: str | None = None
    authentication_method: str | None = None
    psk_configured: bool | None = None
    ikev1_crypto_profile: str | None = None
    ikev2_crypto_profile: str | None = None
    nat_traversal: str | None = None
    disabled: str | None = None


@dataclass(frozen=True, slots=True)
class PANProxyIDSemantics:
    name: str | None
    address_family: str | None = None
    local: str | None = None
    remote: str | None = None
    protocol: str | None = None
    local_port: str | None = None
    remote_port: str | None = None


@dataclass(frozen=True, slots=True)
class PANIPsecTunnelSemantics:
    name: str | None
    source_scope: PANSourceScope | None
    source_path: str
    tunnel_interface: str | None = None
    key_type: str | None = None
    ike_gateways: tuple[str, ...] = ()
    ipsec_crypto_profile: str | None = None
    proxy_ids: tuple[PANProxyIDSemantics, ...] = ()
    disabled: str | None = None
    manual_key_configured: bool | None = None


@dataclass(frozen=True, slots=True)
class PANGlobalProtectSemantics:
    name: str | None
    kind: str
    source_scope: PANSourceScope | None
    source_path: str
    local_interface: str | None = None
    authentication_profile: str | None = None
    ssl_tls_service_profile: str | None = None


@dataclass(frozen=True, slots=True)
class PANVPNTransformResult:
    ike_gateways: tuple[PANIKEGatewaySemantics, ...] = ()
    ipsec_tunnels: tuple[PANIPsecTunnelSemantics, ...] = ()
    ike_crypto_profiles: tuple[PANCryptoProposalSemantics, ...] = ()
    ipsec_crypto_profiles: tuple[PANCryptoProposalSemantics, ...] = ()
    globalprotect: tuple[PANGlobalProtectSemantics, ...] = ()


__all__ = [
    "PANCryptoProposalSemantics",
    "PANGlobalProtectSemantics",
    "PANIKEGatewaySemantics",
    "PANIPsecTunnelSemantics",
    "PANProxyIDSemantics",
    "PANVPNTransformResult",
]
