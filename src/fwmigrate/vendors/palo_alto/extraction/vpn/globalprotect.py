"""PAN-OS GlobalProtect portal and gateway extraction."""

from __future__ import annotations

import xml.etree.ElementTree as ET

from fwmigrate.vendors.palo_alto.model.vpn.globalprotect import (
    PANGlobalProtectClientlessVPN,
    PANGlobalProtectGateway,
    PANGlobalProtectGatewayClientAuth,
    PANGlobalProtectPortal,
    PANGlobalProtectPortalClientConfig,
    PANGlobalProtectPortalGateway,
    PANGlobalProtectRemoteUserTunnel,
)

from ...sanitization import sanitize_panos_attributes
from ..common import (
    common_source_kwargs,
    entry_or_member_values,
    optional_value,
    raw_extra,
    source_fields,
    structured_xml_capture,
    typed_fields,
)
from ..context import PANWalkContext
from ..registry import PANSectionSpec


def _entries(element: ET.Element, tag: str) -> list[ET.Element] | None:
    section = element.find(tag)
    if section is None:
        return None
    entries = section.findall("entry")
    return entries or [section]


def _capture(element: ET.Element | None):
    return sanitize_panos_attributes(structured_xml_capture(element)) if element is not None else None


def _nested_metadata(element: ET.Element, known: set[str], field_map: dict[str, str] | None = None):
    return raw_extra(element, known), {
        (field_map or {}).get(child.tag, child.tag.replace("-", "_"))
        for child in element
        if child.tag in known
    }


def _portal_gateway(element: ET.Element) -> PANGlobalProtectPortalGateway:
    known = {"gateway-type", "gateway", "priority"}
    extra, explicit = _nested_metadata(element, known)
    return PANGlobalProtectPortalGateway(
        gateway_type=optional_value(element, "gateway-type"),
        gateway=optional_value(element, "gateway"),
        priority=optional_value(element, "priority"),
        raw_extra=extra,
        explicit_fields=explicit,
    )


def _client_config(element: ET.Element) -> PANGlobalProtectPortalClientConfig:
    known = {
        "os", "source-user", "save-user-credentials", "portal-2fa",
        "internal-gateway-2fa", "manual-only-gateway-2fa",
        "auto-discovery-external-gateway-2fa", "mdm-enrollment-port",
        "internal-host-detection", "authentication-override", "agent-ui-settings",
        "hip-collection-settings", "agent-configuration", "app-configuration",
        "agent-ui", "hip-collection", "agent-config", "gp-app-config", "gateways",
    }
    extra, explicit = _nested_metadata(
        element,
        known,
        {
            "internal-host-detection": "internal_host_detection",
            "source-user": "source_user",
            "save-user-credentials": "save_user_credentials",
            "portal-2fa": "portal_2fa",
            "internal-gateway-2fa": "internal_gateway_2fa",
            "manual-only-gateway-2fa": "manual_only_gateway_2fa",
            "auto-discovery-external-gateway-2fa": "auto_discovery_external_gateway_2fa",
            "mdm-enrollment-port": "mdm_enrollment_port",
        },
    )
    detection = element.find("internal-host-detection")
    gateways = _entries(element, "gateways")
    if detection is not None:
        if detection.find("ip-address") is not None or detection.find("ip") is not None:
            explicit.add("internal_host_detection_ip")
        if detection.find("hostname") is not None:
            explicit.add("internal_host_detection_hostname")
    selected_tags = (
        ("authentication-override", "authentication_override"),
        ("agent-ui", "agent_ui_settings"),
        ("agent-ui-settings", "agent_ui_settings"),
        ("hip-collection", "hip_collection_settings"),
        ("hip-collection-settings", "hip_collection_settings"),
        ("agent-config", "agent_configuration"),
        ("agent-configuration", "agent_configuration"),
        ("gp-app-config", "app_configuration"),
        ("app-configuration", "app_configuration"),
    )
    for tag, field in selected_tags:
        if element.find(tag) is not None:
            explicit.add(field)
    explicit.intersection_update(PANGlobalProtectPortalClientConfig.model_fields)
    if gateways is not None:
        explicit.add("gateways")
    return PANGlobalProtectPortalClientConfig(
        name=element.get("name"),
        os=entry_or_member_values(element, "os"),
        source_user=entry_or_member_values(element, "source-user"),
        save_user_credentials=optional_value(element, "save-user-credentials"),
        portal_2fa=optional_value(element, "portal-2fa"),
        internal_gateway_2fa=optional_value(element, "internal-gateway-2fa"),
        manual_only_gateway_2fa=optional_value(element, "manual-only-gateway-2fa"),
        auto_discovery_external_gateway_2fa=optional_value(element, "auto-discovery-external-gateway-2fa"),
        mdm_enrollment_port=optional_value(element, "mdm-enrollment-port"),
        internal_host_detection_ip=optional_value(detection, "ip-address") or optional_value(detection, "ip"),
        internal_host_detection_hostname=optional_value(detection, "hostname"),
        authentication_override=_capture(element.find("authentication-override")),
        agent_ui_settings=_capture(
            element.find("agent-ui") if element.find("agent-ui") is not None else element.find("agent-ui-settings")
        ),
        hip_collection_settings=_capture(
            element.find("hip-collection")
            if element.find("hip-collection") is not None
            else element.find("hip-collection-settings")
        ),
        agent_configuration=_capture(
            element.find("agent-config")
            if element.find("agent-config") is not None
            else element.find("agent-configuration")
        ),
        app_configuration=_capture(
            element.find("gp-app-config")
            if element.find("gp-app-config") is not None
            else element.find("app-configuration")
        ),
        gateways=[_portal_gateway(entry) for entry in gateways] if gateways is not None else None,
        raw_extra=extra,
        explicit_fields=explicit,
    )


def _clientless_vpn(element: ET.Element) -> PANGlobalProtectClientlessVPN:
    known = {"hostname", "security-zone", "login-lifetime", "inactivity-logout", "maximum-users", "max-user", "dns-proxy"}
    extra, explicit = _nested_metadata(element, known)
    login = element.find("login-lifetime")
    inactivity = element.find("inactivity-logout")
    login_unit = next((child.tag for child in login if child.tag in {"minutes", "hours"}), None) if login is not None else None
    inactivity_unit = (
        next((child.tag for child in inactivity if child.tag in {"minutes", "hours"}), None)
        if inactivity is not None
        else None
    )
    if login_unit:
        explicit.update({"login_lifetime", "login_lifetime_unit"})
    if inactivity_unit:
        explicit.update({"inactivity_logout", "inactivity_logout_unit"})
    if element.find("max-user") is not None:
        explicit.add("maximum_users")
    explicit.intersection_update(PANGlobalProtectClientlessVPN.model_fields)
    for node, tag in ((login, "login-lifetime"), (inactivity, "inactivity-logout")):
        if node is not None:
            unknown = raw_extra(node, {"minutes", "hours"})
            if unknown:
                extra[tag] = unknown
    return PANGlobalProtectClientlessVPN(
        hostname=optional_value(element, "hostname"),
        security_zone=optional_value(element, "security-zone"),
        login_lifetime=optional_value(login, login_unit) if login_unit else optional_value(element, "login-lifetime"),
        login_lifetime_unit=login_unit,
        inactivity_logout=(
            optional_value(inactivity, inactivity_unit)
            if inactivity_unit
            else optional_value(element, "inactivity-logout")
        ),
        inactivity_logout_unit=inactivity_unit,
        maximum_users=optional_value(element, "max-user") or optional_value(element, "maximum-users"),
        dns_proxy=optional_value(element, "dns-proxy"),
        raw_extra=extra,
        explicit_fields=explicit,
    )


def _client_auth(element: ET.Element) -> PANGlobalProtectGatewayClientAuth:
    known = {
        "operating-system", "os", "authentication-profile", "auto-retrieve-passcode",
        "username-label", "password-label", "authentication-message",
        "user-credential-or-client-cert-required",
    }
    extra, explicit = _nested_metadata(
        element,
        known,
        {
            "os": "operating_system",
            "username-label": "username_label",
            "password-label": "password_label",
            "authentication-message": "authentication_message",
            "user-credential-or-client-cert-required": "user_credential_or_client_cert_required",
        },
    )
    return PANGlobalProtectGatewayClientAuth(
        name=element.get("name"),
        operating_system=optional_value(element, "os") or optional_value(element, "operating-system"),
        authentication_profile=optional_value(element, "authentication-profile"),
        auto_retrieve_passcode=optional_value(element, "auto-retrieve-passcode"),
        username_label=optional_value(element, "username-label"),
        password_label=optional_value(element, "password-label"),
        authentication_message=optional_value(element, "authentication-message"),
        user_credential_or_client_cert_required=optional_value(element, "user-credential-or-client-cert-required"),
        raw_extra=extra,
        explicit_fields=explicit,
    )


def _remote_user_tunnel(element: ET.Element) -> PANGlobalProtectRemoteUserTunnel:
    known = {
        "os", "source-user", "ip-pools", "ip-pool",
        "authentication-server-ip-pools", "authentication-server-ip-pool",
        "split-tunneling", "no-direct-access-to-local-network",
        "retrieve-framed-ip", "retrieve-framed-ip-address",
    }
    field_map = {
        "source-user": "source_user",
        "ip-pools": "ip_pools",
        "ip-pool": "ip_pools",
        "authentication-server-ip-pools": "authentication_server_ip_pools",
        "authentication-server-ip-pool": "authentication_server_ip_pools",
        "no-direct-access-to-local-network": "no_direct_access_to_local_network",
        "retrieve-framed-ip": "retrieve_framed_ip",
        "retrieve-framed-ip-address": "retrieve_framed_ip",
    }
    extra, explicit = typed_fields(element, known, field_map)
    explicit = {name.replace("-", "_") for name in explicit}
    split_tunneling = element.find("split-tunneling")
    if split_tunneling is not None:
        explicit.add("split_tunneling")
    include_domains = split_tunneling.find("include-domains/list") if split_tunneling is not None else None
    if include_domains is not None:
        explicit.add("split_tunnel_include_domains")
    ip_pools = (
        entry_or_member_values(element, "ip-pools")
        if element.find("ip-pools") is not None
        else entry_or_member_values(element, "ip-pool")
    )
    authentication_server_ip_pools = (
        entry_or_member_values(element, "authentication-server-ip-pools")
        if element.find("authentication-server-ip-pools") is not None
        else entry_or_member_values(element, "authentication-server-ip-pool")
    )
    return PANGlobalProtectRemoteUserTunnel(
        name=element.get("name"),
        os=entry_or_member_values(element, "os"),
        source_user=entry_or_member_values(element, "source-user"),
        ip_pools=ip_pools,
        authentication_server_ip_pools=authentication_server_ip_pools,
        split_tunneling=_capture(split_tunneling),
        split_tunnel_include_domains=(
            entry_or_member_values(split_tunneling, "include-domains/list")
            if include_domains is not None
            else None
        ),
        no_direct_access_to_local_network=optional_value(element, "no-direct-access-to-local-network"),
        retrieve_framed_ip=(
            optional_value(element, "retrieve-framed-ip-address")
            or optional_value(element, "retrieve-framed-ip")
        ),
        raw_extra=extra,
        explicit_fields=explicit,
    )


def extract_portal(
    element: ET.Element,
    path: tuple[str, ...],
    context: PANWalkContext,
    source_order: int,
    spec: PANSectionSpec,
) -> PANGlobalProtectPortal:
    extra, explicit = source_fields(element, spec)
    explicit.discard("portal_config")
    portal_config = element.find("portal-config")
    local_address = portal_config.find("local-address") if portal_config is not None else None
    client_authentication = _entries(portal_config, "client-auth") if portal_config is not None else None
    ssl_profile = optional_value(portal_config, "ssl-tls-service-profile") if portal_config is not None else None
    client_config = element.find("client-config")
    if client_config is None and portal_config is not None:
        client_config = portal_config.find("client-config")
    client_configs = _entries(client_config, "configs") if client_config is not None else None
    client_configs = client_configs if client_configs is not None else _entries(element, "client-config")
    clientless = element.find("clientless-vpn")
    if client_configs is not None:
        explicit.add("client_configs")
    if clientless is not None:
        explicit.add("clientless_vpn")
    if local_address is not None:
        explicit.update(
            field
            for field, node in (("local_interface", local_address.find("interface")), ("local_ip", local_address.find("ip")))
            if node is not None
        )
        unknown = raw_extra(local_address, {"interface", "ip"})
        if unknown:
            extra.setdefault("portal-config", {})["local-address"] = unknown
    if client_authentication is not None:
        explicit.add("client_authentication")
    if ssl_profile is not None:
        explicit.add("ssl_tls_service_profile")
    if portal_config is not None:
        unknown = raw_extra(portal_config, {"client-auth", "local-address", "ssl-tls-service-profile"})
        if unknown:
            extra.setdefault("portal-config", {}).update(unknown)
    satellite = element.find("satellite-config")
    if satellite is not None:
        explicit.add("satellite_config")
    return PANGlobalProtectPortal(
        **common_source_kwargs(element, path, context, source_order),
        local_interface=optional_value(local_address, "interface"),
        local_ip=optional_value(local_address, "ip/ipv4") or optional_value(local_address, "ip/ipv6"),
        ssl_tls_service_profile=ssl_profile or optional_value(element, "ssl-tls-service-profile"),
        certificate_profile=optional_value(element, "certificate-profile"),
        clientless_vpn_enabled=optional_value(element, "clientless-vpn-enabled"),
        client_authentication=(
            [_client_auth(item) for item in client_authentication] if client_authentication is not None else None
        ),
        client_configs=[_client_config(item) for item in client_configs] if client_configs is not None else None,
        clientless_vpn=_clientless_vpn(clientless) if clientless is not None else None,
        satellite_config=_capture(satellite),
        raw_extra=extra,
        explicit_fields=explicit,
    )


def extract_gateway(
    element: ET.Element,
    path: tuple[str, ...],
    context: PANWalkContext,
    source_order: int,
    spec: PANSectionSpec,
) -> PANGlobalProtectGateway:
    extra, explicit = source_fields(element, spec)
    selected = spec.section_id == "globalprotect_gateway_selected"
    client_authentication = _entries(element, "client-auth") or _entries(element, "client-authentication")
    remote_user_tunnels = _entries(element, "remote-user-tunnel-configs") or _entries(element, "remote-user-tunnel")
    if client_authentication is not None:
        explicit.add("client_authentication")
    if remote_user_tunnels is not None:
        explicit.add("remote_user_tunnels")
    local_address = element.find("local-address")
    local_interface = optional_value(local_address, "interface") if selected else optional_value(element, "local-interface")
    ip_address_family = (
        optional_value(local_address, "ip-address-family") if selected else optional_value(element, "ip-address-family")
    )
    if local_address is not None:
        if selected:
            explicit.discard("local_address")
        unknown = raw_extra(local_address, {"interface", "ip-address-family"})
        if unknown:
            extra["local-address"] = unknown
        if local_interface is not None:
            explicit.add("local_interface")
        if ip_address_family is not None:
            explicit.add("ip_address_family")
    roles = element.find("roles")
    if roles is not None:
        explicit.add("roles")
    return PANGlobalProtectGateway(
        **common_source_kwargs(element, path, context, source_order),
        tunnel_mode=optional_value(element, "tunnel-mode"),
        local_interface=local_interface,
        local_address=None if selected else optional_value(element, "local-address"),
        ip_address_family=ip_address_family,
        ssl_tls_service_profile=optional_value(element, "ssl-tls-service-profile"),
        certificate_profile=optional_value(element, "certificate-profile"),
        client_authentication=(
            [_client_auth(item) for item in client_authentication] if client_authentication is not None else None
        ),
        remote_user_tunnels=(
            [_remote_user_tunnel(item) for item in remote_user_tunnels] if remote_user_tunnels is not None else None
        ),
        roles=_capture(roles),
        raw_extra=extra,
        explicit_fields=explicit,
    )
