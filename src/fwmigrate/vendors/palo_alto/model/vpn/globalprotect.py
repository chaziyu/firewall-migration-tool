from __future__ import annotations

from typing import Any

from ..common.base import PANNamedSourceModel, PANNestedSourceModel


class PANGlobalProtectPortalGateway(PANNestedSourceModel):
    gateway_type: str | None = None
    gateway: str | None = None
    priority: str | None = None


class PANGlobalProtectPortalClientConfig(PANNestedSourceModel):
    name: str | None = None
    os: list[str] | None = None
    source_user: list[str] | None = None
    save_user_credentials: str | None = None
    portal_2fa: str | None = None
    internal_gateway_2fa: str | None = None
    manual_only_gateway_2fa: str | None = None
    auto_discovery_external_gateway_2fa: str | None = None
    mdm_enrollment_port: str | None = None
    internal_host_detection_ip: str | None = None
    internal_host_detection_hostname: str | None = None
    authentication_override: dict[str, Any] | None = None
    agent_ui_settings: dict[str, Any] | None = None
    hip_collection_settings: dict[str, Any] | None = None
    agent_configuration: dict[str, Any] | None = None
    app_configuration: dict[str, Any] | None = None
    gateways: list[PANGlobalProtectPortalGateway] | None = None


class PANGlobalProtectClientlessVPN(PANNestedSourceModel):
    hostname: str | None = None
    security_zone: str | None = None
    login_lifetime: str | None = None
    login_lifetime_unit: str | None = None
    inactivity_logout: str | None = None
    inactivity_logout_unit: str | None = None
    maximum_users: str | None = None
    dns_proxy: str | None = None


class PANGlobalProtectGatewayClientAuth(PANNestedSourceModel):
    name: str | None = None
    operating_system: str | None = None
    authentication_profile: str | None = None
    auto_retrieve_passcode: str | None = None
    username_label: str | None = None
    password_label: str | None = None
    authentication_message: str | None = None
    user_credential_or_client_cert_required: str | None = None


class PANGlobalProtectPortal(PANNamedSourceModel):
    local_interface: str | None = None
    local_ip: str | None = None
    ssl_tls_service_profile: str | None = None
    certificate_profile: str | None = None
    clientless_vpn_enabled: str | None = None
    client_authentication: list[PANGlobalProtectGatewayClientAuth] | None = None
    client_configs: list[PANGlobalProtectPortalClientConfig] | None = None
    clientless_vpn: PANGlobalProtectClientlessVPN | None = None
    satellite_config: dict[str, Any] | None = None


class PANGlobalProtectRemoteUserTunnel(PANNestedSourceModel):
    name: str | None = None
    os: list[str] | None = None
    source_user: list[str] | None = None
    ip_pools: list[str] | None = None
    authentication_server_ip_pools: list[str] | None = None
    split_tunneling: dict[str, Any] | None = None
    split_tunnel_include_domains: list[str] | None = None
    no_direct_access_to_local_network: str | None = None
    retrieve_framed_ip: str | None = None


class PANGlobalProtectGateway(PANNamedSourceModel):
    tunnel_mode: str | None = None
    local_interface: str | None = None
    local_address: str | None = None
    ip_address_family: str | None = None
    ssl_tls_service_profile: str | None = None
    certificate_profile: str | None = None
    client_authentication: list[PANGlobalProtectGatewayClientAuth] | None = None
    remote_user_tunnels: list[PANGlobalProtectRemoteUserTunnel] | None = None
    roles: dict[str, Any] | None = None


class PANGlobalProtectTunnelBinding(PANNamedSourceModel):
    """Network-tunnel subtree binding for a configured GlobalProtect gateway."""

    tunnel_interface: str | None = None


class PANGlobalProtectClientlessApp(PANNamedSourceModel):
    app_url: str | None = None
    description: str | None = None


class PANGlobalProtectClientlessAppGroup(PANNamedSourceModel):
    members: list[str] | None = None
    description: str | None = None


class PANGlobalProtectMDM(PANNamedSourceModel):
    server: str | None = None
    port: str | None = None
    description: str | None = None


class PANGlobalProtectAppCryptoProfile(PANNamedSourceModel):
    encryption: list[str] | None = None
    authentication: list[str] | None = None
