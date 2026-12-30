"""PAN-OS VPN domain section specifications."""

from __future__ import annotations

from fwmigrate.vendors.palo_alto.model.vpn.globalprotect import (
    PANGlobalProtectAppCryptoProfile,
    PANGlobalProtectClientlessApp,
    PANGlobalProtectClientlessAppGroup,
    PANGlobalProtectGateway,
    PANGlobalProtectMDM,
    PANGlobalProtectPortal,
    PANGlobalProtectTunnelBinding,
)
from fwmigrate.vendors.palo_alto.model.vpn.ike import PANIKECryptoProfile, PANIKEGateway
from fwmigrate.vendors.palo_alto.model.vpn.ipsec import PANIPsecCryptoProfile, PANIPsecTunnel

from ..common import extract_named, extract_structured
from ..registry import section_spec
from .globalprotect import extract_gateway, extract_portal
from .ike import extract_ike_crypto, extract_ike_gateway
from .ipsec import extract_ipsec_crypto, extract_ipsec_tunnel

SECTIONS = (
    section_spec(
        "ipsec_tunnel",
        (("ipsec", "entry"),),
        "vpn.ipsec_tunnels",
        model_type=PANIPsecTunnel,
        scalar=("tunnel-interface", "ipsec-crypto-profile", "tunnel-monitor", "global-protect-satellite", "disabled"),
        nested=("auto-key", "manual-key", "proxy-id"),
        field_map={
            "tunnel-interface": "tunnel_interface",
            "ipsec-crypto-profile": "ipsec_crypto_profile",
            "tunnel-monitor": "tunnel_monitor",
            "global-protect-satellite": "globalprotect_satellite",
        },
        extractor=extract_ipsec_tunnel,
    ),
    section_spec(
        "ike_gateway",
        (("ike", "gateway", "entry"),),
        "vpn.ike_gateways",
        model_type=PANIKEGateway,
        scalar=(
            "disabled", "local-interface", "local-ip", "peer-address-type", "peer-address",
            "ike-version", "ikev1-exchange-mode", "ikev1-crypto-profile", "ikev2-crypto-profile",
            "ikev2-require-cookie", "authentication-method", "ikev1-dpd-enabled",
            "ikev1-dpd-interval", "ikev1-dpd-retry", "ikev2-dpd-enabled", "ikev2-dpd-interval",
            "nat-traversal", "nat-traversal-keepalive", "nat-traversal-udp-checksum",
            "passive-mode", "fragmentation",
        ),
        nested=("authentication", "local-id", "peer-id"),
        extractor=extract_ike_gateway,
    ),
    section_spec(
        "ike_crypto_profile",
        (("ike-crypto-profiles", "entry"),),
        "vpn.ike_crypto_profiles",
        model_type=PANIKECryptoProfile,
        nested=("encryption", "authentication", "hash", "dh-group", "lifetime"),
        extractor=extract_ike_crypto,
    ),
    section_spec(
        "ipsec_crypto_profile",
        (("ipsec-crypto-profiles", "entry"),),
        "vpn.ipsec_crypto_profiles",
        model_type=PANIPsecCryptoProfile,
        nested=("protocol", "esp", "ah", "dh-group", "lifetime"),
        extractor=extract_ipsec_crypto,
    ),
    section_spec(
        "globalprotect_portal",
        (("global-protect", "portal", "entry"),),
        "vpn.globalprotect_portals",
        model_type=PANGlobalProtectPortal,
        scalar=("ssl-tls-service-profile", "certificate-profile", "clientless-vpn-enabled"),
        nested=("portal-config", "client-config", "clientless-vpn"),
        field_map={
            "ssl-tls-service-profile": "ssl_tls_service_profile",
            "certificate-profile": "certificate_profile",
            "clientless-vpn-enabled": "clientless_vpn_enabled",
            "client-config": "client_configs",
            "clientless-vpn": "clientless_vpn",
        },
        extractor=extract_portal,
    ),
    section_spec(
        "globalprotect_gateway",
        (("global-protect", "gateway", "entry"),),
        "vpn.globalprotect_gateways",
        model_type=PANGlobalProtectGateway,
        scalar=("tunnel-mode", "local-interface", "local-address", "ip-address-family", "ssl-tls-service-profile", "certificate-profile"),
        nested=("client-authentication", "remote-user-tunnel"),
        field_map={
            "tunnel-mode": "tunnel_mode",
            "local-interface": "local_interface",
            "local-address": "local_address",
            "ip-address-family": "ip_address_family",
            "ssl-tls-service-profile": "ssl_tls_service_profile",
            "certificate-profile": "certificate_profile",
            "client-authentication": "client_authentication",
            "remote-user-tunnel": "remote_user_tunnels",
        },
        extractor=extract_gateway,
    ),
    section_spec(
        "globalprotect_portal_selected",
        (("global-protect", "global-protect-portal", "entry"),),
        "vpn.globalprotect_portals",
        model_type=PANGlobalProtectPortal,
        scalar=("ssl-tls-service-profile", "certificate-profile", "clientless-vpn-enabled"),
        nested=("portal-config", "satellite-config", "client-config", "clientless-vpn"),
        field_map={
            "ssl-tls-service-profile": "ssl_tls_service_profile",
            "certificate-profile": "certificate_profile",
            "clientless-vpn-enabled": "clientless_vpn_enabled",
            "satellite-config": "satellite_config",
            "client-config": "client_configs",
            "clientless-vpn": "clientless_vpn",
        },
        extractor=extract_portal,
    ),
    section_spec(
        "globalprotect_gateway_selected",
        (("global-protect", "global-protect-gateway", "entry"),),
        "vpn.globalprotect_gateways",
        model_type=PANGlobalProtectGateway,
        scalar=("tunnel-mode", "ssl-tls-service-profile", "certificate-profile"),
        nested=("local-address", "client-auth", "remote-user-tunnel-configs", "roles"),
        field_map={
            "tunnel-mode": "tunnel_mode",
            "ssl-tls-service-profile": "ssl_tls_service_profile",
            "certificate-profile": "certificate_profile",
            "client-auth": "client_authentication",
            "remote-user-tunnel-configs": "remote_user_tunnels",
        },
        extractor=extract_gateway,
    ),
    section_spec(
        "globalprotect_gateway_tunnel_binding",
        (("network", "tunnel", "global-protect-gateway", "entry"),),
        "vpn.globalprotect_tunnel_bindings",
        model_type=PANGlobalProtectTunnelBinding,
        scalar=("tunnel-interface",),
        field_map={"tunnel-interface": "tunnel_interface"},
        extractor=extract_structured(PANGlobalProtectTunnelBinding),
    ),
    section_spec(
        "gp_clientless_app",
        (("global-protect", "clientless-apps", "entry"),),
        "vpn.globalprotect_clientless_apps",
        model_type=PANGlobalProtectClientlessApp,
        scalar=("app-url", "description"),
        field_map={"app-url": "app_url"},
        extractor=extract_named(PANGlobalProtectClientlessApp),
    ),
    section_spec(
        "gp_clientless_app_group",
        (("global-protect", "clientless-app-groups", "entry"),),
        "vpn.globalprotect_clientless_app_groups",
        model_type=PANGlobalProtectClientlessAppGroup,
        members=("members",),
        scalar=("description",),
        extractor=extract_named(PANGlobalProtectClientlessAppGroup),
    ),
    section_spec(
        "gp_mdm",
        (("global-protect", "mdm", "entry"),),
        "vpn.globalprotect_mdms",
        model_type=PANGlobalProtectMDM,
        scalar=("server", "port", "description"),
        extractor=extract_named(PANGlobalProtectMDM),
    ),
    section_spec(
        "gp_app_crypto_profile",
        (("ike", "crypto-profiles", "global-protect-app-crypto-profiles", "entry"),),
        "vpn.globalprotect_app_crypto_profiles",
        model_type=PANGlobalProtectAppCryptoProfile,
        members=("encryption", "authentication"),
        extractor=extract_named(PANGlobalProtectAppCryptoProfile),
    ),
)
