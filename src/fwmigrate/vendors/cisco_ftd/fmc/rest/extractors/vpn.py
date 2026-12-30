"""Site-to-Site VPN, Remote Access VPN, group policy, and certificate extractors."""

from __future__ import annotations

from typing import Any

from fwmigrate.sanitization.secret_redaction import sanitize_source_attributes

from ....model import (
    CiscoFTDCertificate,
    CiscoFTDCertificateEnrollment,
    CiscoFTDCertificateMap,
    CiscoFTDGroupPolicy,
    CiscoFTDIKEPolicy,
    CiscoFTDIPsecProposal,
    CiscoFTDLDAPAttributeMap,
    CiscoFTDRAVPNAddressAssignmentSettings,
    CiscoFTDRAVPNConnectionProfile,
    CiscoFTDRAVPNIPsecCryptoMap,
    CiscoFTDRAVPNIPsecSettings,
    CiscoFTDRAVPNLoadBalanceSettings,
    CiscoFTDRAVPNPolicy,
    CiscoFTDS2SAdvancedSettings,
    CiscoFTDS2SIKESettings,
    CiscoFTDS2SIPsecSettings,
    CiscoFTDS2SVPNEndpoint,
    CiscoFTDS2SVPNTopology,
    CiscoFTDSecureClientSettings,
)
from .context_imports import FMCParsingContext, items_of, ref_field, refs, refs_field


def _vpn_child_records(ctx: FMCParsingContext, family: str, keys: tuple[tuple[str, type], ...]) -> dict[str, list]:
    result = {key: [] for key, _ in keys}
    for parent in items_of(ctx.objects.get(family)):
        ownership = {
            "parent_policy_id": parent.get("id"),
            "parent_policy_name": parent.get("name"),
            "parent_policy_type": family,
        }
        if family == "s2svpns":
            ownership["parent_topology_id"] = parent.get("id")
            ownership["parent_topology_name"] = parent.get("name")
        for key, cls in keys:
            for index, item in enumerate(items_of(parent.get(key)), 1):
                values: dict[str, Any] = {}
                if cls is CiscoFTDS2SIKESettings:
                    v1 = item.get("ikeV1Settings") if isinstance(item.get("ikeV1Settings"), dict) else {}
                    v2 = item.get("ikeV2Settings") if isinstance(item.get("ikeV2Settings"), dict) else {}
                    key_fields = ("manualPreSharedKey", "preSharedKey", "preSharedKeyEncrypted", "psk")
                    psk_values = [block[field] for block in (v1, v2, item) for field in key_fields if field in block]
                    values.update(
                        ikev1_policies=refs_field(v1, "policies"),
                        ikev2_policies=refs_field(v2, "policies"),
                        ike_policies=refs_field(item, "ikePolicies", "ikePolicy"),
                        ikev1_authentication_type=v1.get("authenticationType"),
                        ikev2_authentication_type=v2.get("authenticationType"),
                        ikev1_certificate=ref_field(v1, "certificateAuth"),
                        ikev2_certificate=ref_field(v2, "certificateAuth"),
                        certificates=refs_field(item, "certificates", "certificate"),
                        ikev1_automatic_psk_length=v1.get("automaticPreSharedKeyLength"),
                        ikev2_automatic_psk_length=v2.get("automaticPreSharedKeyLength"),
                        ikev2_hex_psk_only=v2.get("enforceHexBasedPreSharedKeyOnly"),
                        psk_present=True if any(bool(value) for value in psk_values) else None,
                    )
                    values["explicit_fields"] = [
                        field
                        for field, present in (
                            ("ikev1_policies", "policies" in v1),
                            ("ikev2_policies", "policies" in v2),
                            ("ike_policies", any(k in item for k in ("ikePolicies", "ikePolicy"))),
                            ("ikev1_authentication_type", "authenticationType" in v1),
                            ("ikev2_authentication_type", "authenticationType" in v2),
                            ("ikev1_certificate", "certificateAuth" in v1),
                            ("ikev2_certificate", "certificateAuth" in v2),
                            ("certificates", any(k in item for k in ("certificates", "certificate"))),
                            ("ikev1_automatic_psk_length", "automaticPreSharedKeyLength" in v1),
                            ("ikev2_automatic_psk_length", "automaticPreSharedKeyLength" in v2),
                            ("ikev2_hex_psk_only", "enforceHexBasedPreSharedKeyOnly" in v2),
                        )
                        if present
                    ]
                elif cls is CiscoFTDS2SIPsecSettings:
                    pfs = item.get("perfectForwardSecrecy") if isinstance(item.get("perfectForwardSecrecy"), dict) else {}
                    values.update(
                        ikev1_ipsec_proposals=refs_field(item, "ikeV1IpsecProposal"),
                        ikev2_ipsec_proposals=refs_field(item, "ikeV2IpsecProposal"),
                        ipsec_proposals=refs_field(item, "ipsecProposals", "ipsecProposal", "proposals"),
                        pfs_enabled=pfs.get("enabled"),
                        pfs_group=pfs.get("modulusGroup"),
                        lifetime_seconds=item.get("lifetimeSeconds"),
                        lifetime_kilobytes=item.get("lifetimeKilobytes"),
                        ikev2_mode=item.get("ikeV2Mode"),
                        crypto_map_type=item.get("cryptoMapType"),
                        do_not_fragment_policy=item.get("doNotFragmentPolicy"),
                        enable_rri=item.get("enableRRI"),
                        enable_sa_strength_enforcement=item.get("enableSaStrengthEnforcement"),
                        tfc_packets=item.get("tfcPackets") if isinstance(item.get("tfcPackets"), dict) else None,
                        validate_incoming_icmp_error_message=item.get("validateIncomingIcmpErrorMessage"),
                    )
                    values["explicit_fields"] = [
                        field
                        for field, present in (
                            ("ikev1_ipsec_proposals", "ikeV1IpsecProposal" in item),
                            ("ikev2_ipsec_proposals", "ikeV2IpsecProposal" in item),
                            ("ipsec_proposals", any(k in item for k in ("ipsecProposals", "ipsecProposal", "proposals"))),
                            ("pfs_enabled", "enabled" in pfs),
                            ("pfs_group", "modulusGroup" in pfs),
                            ("lifetime_seconds", "lifetimeSeconds" in item),
                            ("lifetime_kilobytes", "lifetimeKilobytes" in item),
                            ("ikev2_mode", "ikeV2Mode" in item),
                            ("crypto_map_type", "cryptoMapType" in item),
                            ("do_not_fragment_policy", "doNotFragmentPolicy" in item),
                            ("enable_rri", "enableRRI" in item),
                            ("enable_sa_strength_enforcement", "enableSaStrengthEnforcement" in item),
                            ("tfc_packets", "tfcPackets" in item),
                            ("validate_incoming_icmp_error_message", "validateIncomingIcmpErrorMessage" in item),
                        )
                        if present
                    ]
                elif cls is CiscoFTDS2SAdvancedSettings:
                    ike = item.get("advancedIkeSetting") if isinstance(item.get("advancedIkeSetting"), dict) else {}
                    tunnel = item.get("advancedTunnelSetting") if isinstance(item.get("advancedTunnelSetting"), dict) else {}
                    values.update(
                        ike_keepalive_settings=ike.get("ikeKeepaliveSettings"),
                        advanced_ike_settings=ike or None,
                        advanced_ipsec_settings=item.get("advancedIpsecSetting")
                        if isinstance(item.get("advancedIpsecSetting"), dict)
                        else None,
                        advanced_tunnel_settings=tunnel or None,
                    )
                    values["explicit_fields"] = [
                        field for field, value in values.items() if field != "explicit_fields" and value is not None
                    ]
                elif cls is CiscoFTDRAVPNAddressAssignmentSettings:
                    for target, (kind, candidates) in {
                        "address_pools": ("refs", ("addressPools", "ipv4AddressPools", "ipv6AddressPools")),
                        "assignment_method": ("raw", ("assignmentMethod",)),
                        "allow_reuse": ("raw", ("allowReuse",)),
                        "reuse_delay": ("raw", ("ipAddressReuseInterval", "reuseDelay", "addressReuseDelay")),
                        "external_assignment": ("ref", ("externalAssignment",)),
                        "use_authorization_server_for_ipv4": ("raw", ("useAuthorizationServerForIPv4",)),
                        "use_authorization_server_for_ipv6": ("raw", ("useAuthorizationServerForIPv6",)),
                        "use_dhcp": ("raw", ("useDHCP",)),
                        "use_internal_address_pool_for_ipv4": ("raw", ("useInternalAddressPoolForIPv4",)),
                        "use_internal_address_pool_for_ipv6": ("raw", ("useInternalAddressPoolForIPv6",)),
                    }.items():
                        source_key = next((candidate for candidate in candidates if candidate in item), None)
                        if source_key is not None:
                            values[target] = (
                                refs(item[source_key])
                                if kind == "refs"
                                else ref_field(item, source_key)
                                if kind == "ref"
                                else sanitize_source_attributes(item[source_key])
                            )
                    values["explicit_fields"] = list(values)
                elif cls is CiscoFTDRAVPNIPsecSettings:
                    for target, source_key in (
                        ("ikev2_settings", "ikev2settings"),
                        ("ipsec_settings", "ipsecsettings"),
                        ("nat_keepalive", "natKeepaliveMessageTraversal"),
                    ):
                        if source_key in item:
                            values[target] = sanitize_source_attributes(item[source_key])
                    values["explicit_fields"] = list(values)
                elif cls is CiscoFTDSecureClientSettings:
                    for target, candidates in (
                        ("packages", ("clientPackages", "secureClientPackages")),
                        ("profiles", ("clientProfiles", "secureClientProfiles")),
                    ):
                        source_key = next((candidate for candidate in candidates if candidate in item), None)
                        if source_key is not None:
                            values[target] = refs(item[source_key])
                    values["explicit_fields"] = list(values)
                result[key].append(
                    ctx.record(
                        item,
                        index,
                        cls,
                        source_path=f"objects/{family}/{key}",
                        parent_keys=(str(parent["id"]),) if parent.get("id") is not None else (),
                        **values,
                        source_attributes={**ownership, "resource_type": key},
                    )
                )
    return result


def _vpn_records(ctx: FMCParsingContext, families: tuple[tuple[str, str], ...], legacy_key: str, cls) -> list:
    def adapt(item: dict, index: int, version: str, resource_type: str):
        values: dict[str, Any] = {"ike_version": version}
        if cls is CiscoFTDIKEPolicy:
            fields = {
                "priority": "priority",
                "lifetime_in_seconds": "lifetimeInSeconds",
                "authentication_method": "authenticationMethod",
                "encryption": "encryption",
                "hash": "hash",
                "diffie_hellman_group": "diffieHellmanGroup",
                "encryption_algorithms": "encryptionAlgorithms",
                "integrity_algorithms": "integrityAlgorithms",
                "prf_integrity_algorithms": "prfIntegrityAlgorithms",
                "diffie_hellman_groups": "diffieHellmanGroups",
            }
            values.update({field: item[key] for field, key in fields.items() if key in item})
            explicit = [field for field, key in fields.items() if key in item]
        elif cls is CiscoFTDIPsecProposal:
            fields = {
                "esp_encryption": "espEncryption",
                "esp_hash": "espHash",
                "encryption_algorithms": "encryptionAlgorithms",
                "integrity_algorithms": "integrityAlgorithms",
            }
            values.update({field: item[key] for field, key in fields.items() if key in item})
            explicit = [field for field, key in fields.items() if key in item]
        else:
            explicit = []
        return ctx.record(
            item,
            index,
            cls,
            source_path=f"objects/{resource_type}",
            **values,
            explicit_fields=explicit,
            source_attributes={"resource_type": resource_type},
        )

    if any(key in ctx.source_objects for key, _ in families):
        return [
            adapt(item, index, version, key)
            for key, version in families
            for index, item in enumerate(ctx.objects.get(key, []), 1)
        ]
    return [
        ctx.record(
            item,
            index,
            cls,
            source_path=f"payload/{legacy_key}",
            ike_version=item.get("ike_version"),
            explicit_fields=["ike_version"] if "ike_version" in item else [],
            source_attributes={"resource_type": legacy_key},
        )
        for index, item in enumerate(items_of(ctx.payload.get(legacy_key)), 1)
    ]


def _adapt_certificate(ctx: FMCParsingContext, item: dict, index: int, family: str) -> CiscoFTDCertificate:
    validity = {key: item[key] for key in ("validityStartDate", "validityEndDate", "notBefore", "notAfter") if key in item}
    metadata = {key: item[key] for key in ("fingerprint", "serialNumber", "algorithm", "keyLength", "isCA") if key in item}
    presence_key = next((key for key in ("privateKeyPresent", "private_key_present") if key in item), None)
    secret_keys = ("privateKey", "private_key", "pkcs12")
    private_key_present = (
        item[presence_key]
        if presence_key
        else any(bool(item[key]) for key in secret_keys if key in item)
        if any(key in item for key in secret_keys)
        else None
    )
    explicit = [field for field in ("issuer", "subject") if field in item]
    if validity:
        explicit.append("validity")
    if metadata:
        explicit.append("certificate_metadata")
    if presence_key or any(key in item for key in secret_keys):
        explicit.append("private_key_present")
    if "type" in item and family not in {"internalcertificates", "device_certificates"}:
        explicit.append("certificate_type")
    return ctx.record(
        item,
        index,
        CiscoFTDCertificate,
        source_path=f"objects/{family}",
        certificate_type=(
            "internal"
            if family == "internalcertificates"
            else "device"
            if family == "device_certificates"
            else item.get("type") or family
        ),
        source_collection=family,
        device_id=str(item.get("deviceId") or item.get("device_id"))
        if item.get("deviceId") or item.get("device_id")
        else None,
        issuer=item.get("issuer"),
        subject=item.get("subject"),
        validity=validity or None,
        certificate_metadata=metadata or None,
        private_key_present=private_key_present,
        explicit_fields=explicit,
    )


def _adapt_group_policy(ctx: FMCParsingContext, item: dict, index: int) -> CiscoFTDGroupPolicy:
    fields = {
        "vpn_access": ("raw", ("vpnAccess",)),
        "protocols": ("raw", ("protocols", "vpnProtocols")),
        "connection_settings": ("raw", ("connectionSettings",)),
        "dns_servers": ("raw", ("dnsServers",)),
        "wins_servers": ("raw", ("winsServers",)),
        "domain_name": ("raw", ("domainName", "defaultDomain")),
        "realm": ("ref", ("realm", "realmId")),
        "aaa_server_group": ("ref", ("aaaServerGroup", "authenticationServerGroup")),
        "address_pools": ("refs", ("addressPools", "ipv4AddressPools", "ipv6AddressPools")),
        "split_tunnel_policy": ("raw", ("splitTunnelPolicy",)),
        "split_tunnel_networks": ("refs", ("splitTunnelNetworks",)),
        "split_dns": ("raw", ("splitDns", "splitDNS")),
        "secure_client": ("refs", ("secureClient", "secureClientPackages", "secureClientProfiles")),
        "session_settings": ("raw", ("sessionSettings",)),
        "simultaneous_logins": ("raw", ("simultaneousLogins",)),
    }
    result = ctx.ra_record(
        item,
        index,
        CiscoFTDGroupPolicy,
        fields,
        source_path="objects/grouppolicies",
    )
    general = item.get("generalSettings") if isinstance(item.get("generalSettings"), dict) else {}
    assignment = general.get("addressAssignment") if isinstance(general.get("addressAssignment"), dict) else {}
    split_settings = general.get("splitTunnelSettings") if isinstance(general.get("splitTunnelSettings"), dict) else {}
    client = item.get("anyConnectSettings") if isinstance(item.get("anyConnectSettings"), dict) else {}
    advanced = item.get("advancedSettings") if isinstance(item.get("advancedSettings"), dict) else {}
    session = advanced.get("sessionSettings") if isinstance(advanced.get("sessionSettings"), dict) else {}

    def nested(field: str, value: Any):
        if field not in result.explicit_fields:
            setattr(result, field, sanitize_source_attributes(value))
            result.explicit_fields.append(field)

    if "protocol" in item:
        nested("protocols", item["protocol"])
    dns = [general[key] for key in ("primaryDNSServer", "secondaryDNSServer") if key in general]
    if dns:
        nested("dns_servers", dns)
    wins = [general[key] for key in ("primaryWINSServer", "secondaryWINSServer") if key in general]
    if wins:
        nested("wins_servers", wins)
    if "defaultDomainName" in assignment:
        nested("domain_name", assignment["defaultDomainName"])
    pool_values = [refs(assignment[key]) for key in ("ipv4LocalAddressPool", "ipv6LocalAddressPool") if key in assignment]
    pools = [ref for value in pool_values if value is not None for ref in value]
    if pools or any(key in assignment for key in ("ipv4LocalAddressPool", "ipv6LocalAddressPool")):
        if "address_pools" not in result.explicit_fields:
            result.address_pools = pools if all(value is not None for value in pool_values) else None
            result.explicit_fields.append("address_pools")
    policies = {key: split_settings[key] for key in ("ipv4SplitTunnelPolicy", "ipv6SplitTunnelPolicy") if key in split_settings}
    if policies:
        nested("split_tunnel_policy", policies)
    if "splitTunnelACL" in split_settings:
        result.split_tunnel_acl = ref_field(split_settings, "splitTunnelACL")
        result.explicit_fields.append("split_tunnel_acl")
    split_dns = {key: split_settings[key] for key in ("splitDNSDomainList", "splitDNSRequestPolicy") if key in split_settings}
    if split_dns:
        nested("split_dns", split_dns)
    if "connectionSettings" in client:
        nested("connection_settings", client["connectionSettings"])
    if "vpnClientProfile" in client and "secure_client" not in result.explicit_fields:
        result.secure_client = refs(client["vpnClientProfile"])
        result.explicit_fields.append("secure_client")
    if "sessionSettings" in advanced:
        nested("session_settings", advanced["sessionSettings"])
    if "simultaneousLoginPerUser" in session:
        nested("simultaneous_logins", session["simultaneousLoginPerUser"])
    split = item.get("splitTunnel")
    if isinstance(split, dict):
        if "policy" in split and "split_tunnel_policy" not in result.explicit_fields:
            result.split_tunnel_policy = sanitize_source_attributes(split["policy"])
            result.explicit_fields.append("split_tunnel_policy")
        if "networks" in split and "split_tunnel_networks" not in result.explicit_fields:
            result.split_tunnel_networks = refs(split["networks"])
            result.explicit_fields.append("split_tunnel_networks")
    elif isinstance(split, list) and "split_tunnel_networks" not in result.explicit_fields:
        result.split_tunnel_networks = refs(split)
        result.explicit_fields.append("split_tunnel_networks")
    return result


def _adapt_ra_profile(ctx: FMCParsingContext, item: dict, index: int, vpn: dict) -> CiscoFTDRAVPNConnectionProfile:
    profile = ctx.ra_record(
        item,
        index,
        CiscoFTDRAVPNConnectionProfile,
        {
            "alias": ("raw", ("groupAlias", "alias")),
            "group_url": ("raw", ("groupUrl", "groupURL")),
            "enabled": ("raw", ("enabled",)),
            "authentication_method": ("raw", ("authenticationMethod",)),
            "realm": ("ref", ("realm", "authenticationRealm")),
            "authentication_server": (
                "ref",
                ("primaryAuthenticationServer", "authenticationServerGroup", "authenticationServer"),
            ),
            "authorization": ("ref", ("authorizationServer", "authorization")),
            "accounting_server": ("ref", ("accountingServer",)),
            "address_assignment": ("raw", ("addressAssignment", "dhcpServersForAddressAssignment")),
            "address_pools": (
                "refs",
                ("addressPools", "ipv4AddressPools", "ipv6AddressPools", "ipv4AddressPool", "ipv6AddressPool"),
            ),
            "default_group_policy": ("ref", ("defaultGroupPolicy", "groupPolicy")),
            "certificates": ("refs", ("certificates", "certificate")),
            "certificate_maps": ("refs", ("certificateMaps", "certificateMap")),
            "connection_settings": ("raw", ("connectionSettings",)),
        },
        source_path="objects/ravpns/connection_profiles",
        parent_keys=(str(vpn["id"]),) if vpn.get("id") is not None else (),
        parent_policy_id=str(vpn.get("id")) if vpn.get("id") is not None else None,
        parent_policy_name=vpn.get("name"),
        source_attributes={"parent_policy_id": vpn.get("id"), "parent_policy_name": vpn.get("name")},
    )
    pools = [key for key in ("ipv4AddressPool", "ipv6AddressPool", "ipv4AddressPools", "ipv6AddressPools") if key in item]
    if pools:
        parsed = [refs(item[key]) for key in pools if item[key] is not None]
        profile.address_pools = (
            [ref for value in parsed for ref in value] if all(value is not None for value in parsed) else None
        )
        if "address_pools" not in profile.explicit_fields:
            profile.explicit_fields.append("address_pools")
    return profile


def extract_vpn(ctx: FMCParsingContext) -> dict[str, list]:
    objects = ctx.objects
    s2s_children = _vpn_child_records(
        ctx,
        "s2svpns",
        (
            ("ike_settings", CiscoFTDS2SIKESettings),
            ("ipsec_settings", CiscoFTDS2SIPsecSettings),
            ("advanced_settings", CiscoFTDS2SAdvancedSettings),
        ),
    )
    ra_children = _vpn_child_records(
        ctx,
        "ravpns",
        (
            ("ipsec_advanced_settings", CiscoFTDRAVPNIPsecSettings),
            ("ldap_attribute_maps", CiscoFTDLDAPAttributeMap),
            ("load_balance_settings", CiscoFTDRAVPNLoadBalanceSettings),
            ("address_assignment_settings", CiscoFTDRAVPNAddressAssignmentSettings),
            ("secure_client_customization_settings", CiscoFTDSecureClientSettings),
            ("ipsec_crypto_maps", CiscoFTDRAVPNIPsecCryptoMap),
        ),
    )
    return {
        "certificates": [
            _adapt_certificate(ctx, item, i, family)
            for family in ("internalcertificates", "device_certificates", "externalcertificates", "externalcacertificates")
            for i, item in enumerate(objects.get(family, []), 1)
        ],
        "group_policies": [_adapt_group_policy(ctx, item, i) for i, item in enumerate(objects.get("grouppolicies", []), 1)],
        "certificate_maps": [
            ctx.ra_record(
                item,
                i,
                CiscoFTDCertificateMap,
                {
                    "conditions": ("raw", ("conditions", "rules")),
                    "connection_profile": ("ref", ("connectionProfile",)),
                    "group_policy": ("ref", ("groupPolicy",)),
                },
                source_path="objects/certificatemaps",
            )
            for i, item in enumerate(objects.get("certificatemaps", []), 1)
        ],
        "certificate_enrollments": ctx.object_records("certenrollments", CiscoFTDCertificateEnrollment),
        "s2s_ike_settings": s2s_children["ike_settings"],
        "s2s_ipsec_settings": s2s_children["ipsec_settings"],
        "s2s_advanced_settings": s2s_children["advanced_settings"],
        "ra_vpn_ipsec_settings": ra_children["ipsec_advanced_settings"],
        "ldap_attribute_maps": ra_children["ldap_attribute_maps"],
        "ra_vpn_load_balance_settings": ra_children["load_balance_settings"],
        "ra_vpn_address_assignment_settings": ra_children["address_assignment_settings"],
        "secure_client_settings": ra_children["secure_client_customization_settings"],
        "ra_vpn_ipsec_crypto_maps": ra_children["ipsec_crypto_maps"],
        "s2s_vpn_topologies": ctx.object_records("s2svpns", CiscoFTDS2SVPNTopology),
        "s2s_vpn_endpoints": [
            ctx.record(
                item,
                i,
                CiscoFTDS2SVPNEndpoint,
                source_path="objects/s2svpns/endpoints",
                parent_keys=(str(vpn["id"]),) if vpn.get("id") is not None else (),
                device=ref_field(item, "device", "managedDevice"),
                interface=ref_field(item, "interface"),
                vti=ref_field(item, "vti", "virtualTunnelInterface"),
                protected_networks=refs(item["protectedNetworks"].get("networks"))
                if isinstance(item.get("protectedNetworks"), dict) and "networks" in item["protectedNetworks"]
                else refs_field(item, "protectedNetworks", "networks"),
                peer_type=item.get("peerType"),
                connection_type=item.get("connectionType"),
                extranet=item.get("extranet"),
                extranet_info=item.get("extranetInfo") if isinstance(item.get("extranetInfo"), dict) else None,
                peer_ip_address=(
                    item.get("extranetInfo", {}).get("ipAddress") if isinstance(item.get("extranetInfo"), dict) else None
                ),
                local_identity_type=item.get("localIdentityType"),
                local_identity=item.get("localIdentityString"),
                local_identity_enabled=item.get("isLocalTunnelIdEnabled"),
                source_attributes={"parent_topology_id": vpn.get("id"), "parent_topology_name": vpn.get("name")},
            )
            for vpn in objects.get("s2svpns", [])
            for i, item in enumerate(items_of(vpn.get("endpoints")), 1)
        ],
        "ike_policies": _vpn_records(
            ctx, (("ikev1policies", "IKEv1"), ("ikev2policies", "IKEv2")), "ike_policies", CiscoFTDIKEPolicy
        ),
        "ipsec_proposals": _vpn_records(
            ctx,
            (("ikev1ipsecproposals", "IKEv1"), ("ikev2ipsecproposals", "IKEv2")),
            "ipsec_proposals",
            CiscoFTDIPsecProposal,
        ),
        "ra_vpn_policies": [
            ctx.ra_record(
                item,
                i,
                CiscoFTDRAVPNPolicy,
                {
                    "target_devices": ("refs", ("targetDevices", "devices")),
                    "access_interfaces": ("refs", ("accessInterfaces", "interfaces")),
                    "certificates": ("refs", ("certificates", "certificate")),
                    "certificate_maps": ("refs", ("certificateMaps", "certificateMap")),
                    "certificate_map_settings": ("raw", ("certificate_map_settings", "certificateMapSettings")),
                    "connection_profiles": ("refs", ("connectionProfiles",)),
                    "group_policies": ("refs", ("groupPolicies",)),
                    "address_pools": ("refs", ("addressPools",)),
                    "realms": ("refs", ("realms", "realm")),
                    "ssl_tls_settings": ("raw", ("sslTlsSettings", "sslSettings")),
                    "dtls_settings": ("raw", ("dtlsSettings",)),
                    "session_settings": ("raw", ("sessionSettings",)),
                },
                source_path="objects/ravpns",
            )
            for i, item in enumerate(objects.get("ravpns", []), 1)
        ],
        "ra_vpn_connection_profiles": [
            _adapt_ra_profile(ctx, item, i, vpn)
            for vpn in objects.get("ravpns", [])
            for i, item in enumerate(items_of(vpn.get("connection_profiles")), 1)
        ],
    }
