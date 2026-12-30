"""Administration, realm/user identity, DHCP, and fallback native-resource extractors."""

from __future__ import annotations

from fwmigrate.sanitization.secret_redaction import sanitize_source_attributes

from ....model import (
    CiscoFTDDHCPRelaySettings,
    CiscoFTDDHCPServer,
    CiscoFTDFMCUser,
    CiscoFTDFMCUserRole,
    CiscoFTDLocalRealmUser,
    CiscoFTDNativeResource,
    CiscoFTDRealm,
    CiscoFTDRealmUser,
    CiscoFTDRealmUserGroup,
)
from .context_imports import FMCParsingContext, items_of, ref_field, reference, refs_field

TYPED_OBJECT_FAMILIES = {
    "networkaddresses",
    "network_address_overrides",
    "policy_assignments",
    "hosts",
    "networks",
    "ranges",
    "fqdnobjects",
    "networkgroups",
    "protocolportobjects",
    "portobjectgroups",
    "securityzones",
    "interfacegroups",
    "applications",
    "timeranges",
    "filepolicies",
    "decryptionpolicies",
    "dnspolicies",
    "intrusionpolicies",
    "realms",
    "realmusergroups",
    "realmusers",
    "localrealmusers",
    "s2svpns",
    "ravpns",
    "identitypolicies",
    "variablesets",
    "urlcategories",
    "vlanobjects",
    "slamonitors",
    "ikev1policies",
    "ikev2policies",
    "ikev1ipsecproposals",
    "ikev2ipsecproposals",
    "ipv4addresspools",
    "ipv6addresspools",
    "grouppolicies",
    "certificatemaps",
    "certenrollments",
    "internalcertificates",
    "device_certificates",
    "externalcertificates",
    "externalcacertificates",
    "prefilterpolicies",
    "networkanalysispolicies",
}


def _adapt_realm(ctx: FMCParsingContext, item: dict, index: int) -> CiscoFTDRealm:
    fields = {
        "realm_type": ("realmType",),
        "enabled": ("enabled",),
        "description": ("description",),
        "base_dn": ("baseDn",),
        "group_dn": ("groupDn",),
        "group_attribute": ("groupAttribute",),
        "ad_primary_domain": ("adPrimaryDomain",),
        "included_users": ("includedUsers",),
        "excluded_users": ("excludedUsers",),
        "included_groups": ("includedGroups",),
        "excluded_groups": ("excludedGroups",),
        "identity_provider": ("identityProvider",),
    }
    values = {
        field: item[key]
        for field, aliases in fields.items()
        if (key := next((key for key in aliases if key in item), None)) is not None
    }
    explicit = list(values)
    if "directoryConfigurations" in item:
        values["directory_configurations"] = sanitize_source_attributes({"items": item["directoryConfigurations"]})["items"]
        explicit.append("directory_configurations")
    if "idpSettings" in item:
        values["idp_settings"] = sanitize_source_attributes({"settings": item["idpSettings"]})["settings"]
        explicit.append("idp_settings")
    sync_keys = ("updateHour", "updateInterval")
    sync = {key: item[key] for key in sync_keys if key in item}
    if "synchronizationSettings" in item and isinstance(item["synchronizationSettings"], dict):
        sync.update(item["synchronizationSettings"])
    if sync:
        values["synchronization_settings"] = sanitize_source_attributes(sync)
        explicit.append("synchronization_settings")
    values["explicit_fields"] = explicit
    return ctx.record(item, index, CiscoFTDRealm, source_path="objects/realms", **values)


def _adapt_realm_identity(
    ctx: FMCParsingContext,
    item: dict,
    index: int,
    cls,
    *,
    source_path: str,
    user: bool = False,
):
    fields = {
        "username": ("username", "name"),
        "external_id": ("externalId",),
        "distinguished_name": ("distinguishedName", "dn"),
        "resolved": ("resolved",),
        "synchronized": ("synchronized",),
    }
    if not user:
        fields.pop("username")
    values = {
        field: item[key]
        for field, aliases in fields.items()
        if (key := next((key for key in aliases if key in item), None)) is not None
    }
    explicit = list(values)
    if "metadata" in item and isinstance(item["metadata"], dict) and "resolved" in item["metadata"] and "resolved" not in values:
        values["resolved"] = item["metadata"]["resolved"]
        explicit.append("resolved")
    if "forPolicy" in item:
        values["for_policy"] = item["forPolicy"]
        explicit.append("for_policy")
    metadata = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
    if "lastSynced" in metadata:
        values["last_synced"] = metadata["lastSynced"]
        explicit.append("last_synced")
    if "realm" in item:
        values["realm"] = ref_field(item, "realm")
        explicit.append("realm")
    if user:
        for field, keys in (("groups", ("groups", "realmUserGroups")),):
            key = next((key for key in keys if key in item), None)
            if key is not None:
                values[field] = refs_field(item, key)
                explicit.append(field)
    values["explicit_fields"] = explicit
    return ctx.record(item, index, cls, source_path=source_path, **values)


def _adapt_local_realm_user(ctx: FMCParsingContext, item: dict, index: int) -> CiscoFTDLocalRealmUser:
    keys = {
        "username": ("username", "name"),
        "enabled": ("enabled",),
        "password_configured": ("passwordConfigured", "hasPassword"),
    }
    values = {
        field: item[key]
        for field, aliases in keys.items()
        if (key := next((key for key in aliases if key in item), None)) is not None
    }
    explicit = list(values)
    if ("password" in item or "passwordHash" in item or "password_hash" in item) and not any(
        key in item for key in ("passwordConfigured", "hasPassword")
    ):
        secret_value = item.get("password", item.get("passwordHash", item.get("password_hash")))
        values["password_configured"] = True if secret_value not in (None, "") else None
        if "password_configured" not in explicit:
            explicit.append("password_configured")
    if "realm" in item:
        values["realm"] = ref_field(item, "realm")
        explicit.append("realm")
    for field, aliases in (("groups", ("groups", "realmUserGroups")),):
        key = next((key for key in aliases if key in item), None)
        if key is not None:
            values[field] = refs_field(item, key)
            explicit.append(field)
    values["explicit_fields"] = explicit
    return ctx.record(item, index, CiscoFTDLocalRealmUser, source_path="objects/localrealmusers", **values)


def _adapt_fmc_role(ctx: FMCParsingContext, item: dict, index: int) -> CiscoFTDFMCUserRole:
    fields = {
        "description": ("description",),
        "predefined": ("predefined", "isPredefined"),
        "custom": ("custom", "isCustom"),
        "menu_permissions": ("menuPermissions", "menuAccessPermissions"),
        "system_permissions": ("systemPermissions", "systemAccessPermissions"),
        "role_escalation": ("roleEscalation",),
        "other_permissions": ("permissions",),
    }
    values = {
        field: sanitize_source_attributes({key: item[key]})[key]
        for field, aliases in fields.items()
        if (key := next((key for key in aliases if key in item), None)) is not None
    }
    values["explicit_fields"] = list(values)
    return ctx.record(item, index, CiscoFTDFMCUserRole, source_path="fmc_roles", **values)


def _adapt_fmc_user(ctx: FMCParsingContext, item: dict, index: int) -> CiscoFTDFMCUser:
    fields = {
        "username": ("username", "name"),
        "enabled": ("isUserEnabled", "enabled"),
        "authentication_type": ("authenticationMethod", "authenticationType"),
        "external_identity": ("externalIdentity",),
    }
    values = {
        field: sanitize_source_attributes({key: item[key]})[key]
        for field, aliases in fields.items()
        if (key := next((key for key in aliases if key in item), None)) is not None
    }
    explicit = list(values)
    for field, aliases in (("authentication_source", ("authenticationSource", "authSource")),):
        key = next((key for key in aliases if key in item), None)
        if key is not None:
            values[field] = ref_field(item, key)
            explicit.append(field)
    key = next((key for key in ("roles", "role") if key in item), None)
    if key is not None:
        values["roles"] = refs_field(item, key)
        explicit.append("roles")
    values["explicit_fields"] = explicit
    return ctx.record(item, index, CiscoFTDFMCUser, source_path="fmc_users", **values)


def extract_management(ctx: FMCParsingContext) -> dict[str, list]:
    objects = ctx.objects
    native: list = []
    for collection_name, items in objects.items():
        if collection_name in TYPED_OBJECT_FAMILIES:
            continue
        native.extend(
            ctx.record(
                item,
                index,
                CiscoFTDNativeResource,
                source_path=f"objects/{collection_name}",
                source_attributes={"resource_type": collection_name, "ownership": "domain"},
                raw_extra=sanitize_source_attributes(
                    {
                        key: value
                        for key, value in item.items()
                        if not (
                            collection_name in {"siurlfeeds", "siipfeeds"}
                            and key.casefold().replace("_", "")
                            in {
                                "entries",
                                "members",
                                "feeddata",
                                "downloadedentries",
                                "content",
                                "contents",
                                "ipaddresses",
                                "domains",
                            }
                        )
                    }
                ),
            )
            for index, item in enumerate(items_of(items), 1)
        )

    dhcp: list = []
    dhcp_relay_settings: list = []
    for device in items_of(ctx.payload.get("devices")):
        device_id = str(device.get("id") or "")
        device_name = str(device["name"]) if device.get("name") is not None else None
        resources = device.get("resources") if isinstance(device.get("resources"), dict) else {}
        dhcp.extend(
            ctx.record(
                item,
                index,
                CiscoFTDDHCPServer,
                source_path="devices/resources/dhcp_servers",
                parent_keys=(device_id,) if device_id else (),
                interface=reference(item["interfaceName"]) if item.get("interfaceName") is not None else None,
                explicit_fields=["interface"] if "interfaceName" in item else [],
                source_attributes={"device_id": device_id, "device_name": device_name, "domain_id": ctx.domain_id},
            )
            for index, item in enumerate(items_of(resources.get("dhcp_servers")), 1)
        )
        dhcp_relay_settings.extend(
            ctx.record(
                item,
                index,
                CiscoFTDDHCPRelaySettings,
                source_path="devices/resources/dhcp_relay_settings",
                parent_keys=(device_id,) if device_id else (),
                relay_agents=sanitize_source_attributes(item.get("dhcpRelayAgent")) if "dhcpRelayAgent" in item else None,
                relay_servers=sanitize_source_attributes(item.get("dhcpRelayServers")) if "dhcpRelayServers" in item else None,
                ipv4_timeout_seconds=item.get("ipv4TimeoutInSec") if "ipv4TimeoutInSec" in item else None,
                ipv6_timeout_seconds=item.get("ipv6TimeoutInSec") if "ipv6TimeoutInSec" in item else None,
                trust_all_information=(
                    item.get("trustAllInformation")
                    if "trustAllInformation" in item
                    else item.get("isTrustAllInformation")
                    if "isTrustAllInformation" in item
                    else None
                ),
                explicit_fields=[
                    field
                    for field, keys in (
                        ("relay_agents", ("dhcpRelayAgent",)),
                        ("relay_servers", ("dhcpRelayServers",)),
                        ("ipv4_timeout_seconds", ("ipv4TimeoutInSec",)),
                        ("ipv6_timeout_seconds", ("ipv6TimeoutInSec",)),
                        ("trust_all_information", ("trustAllInformation", "isTrustAllInformation")),
                    )
                    if any(key in item for key in keys)
                ],
                source_attributes={"device_id": device_id, "device_name": device_name, "domain_id": ctx.domain_id},
            )
            for index, item in enumerate(items_of(resources.get("dhcp_relay_settings")), 1)
        )

    return {
        "native_resources": native,
        "dhcp_servers": dhcp,
        "dhcp_relay_settings": dhcp_relay_settings,
        "fmc_user_roles": [
            _adapt_fmc_role(ctx, item, i) for i, item in enumerate(items_of(ctx.payload.get("fmc_roles")), 1)
        ],
        "fmc_users": [_adapt_fmc_user(ctx, item, i) for i, item in enumerate(items_of(ctx.payload.get("fmc_users")), 1)],
        "realms": [_adapt_realm(ctx, item, i) for i, item in enumerate(objects.get("realms", []), 1)],
        "realm_user_groups": [
            _adapt_realm_identity(ctx, item, i, CiscoFTDRealmUserGroup, source_path="objects/realmusergroups")
            for i, item in enumerate(objects.get("realmusergroups", []), 1)
        ],
        "realm_users": [
            _adapt_realm_identity(
                ctx, item, i, CiscoFTDRealmUser, source_path="objects/realmusers", user=True
            )
            for i, item in enumerate(objects.get("realmusers", []), 1)
        ],
        "local_realm_users": [
            _adapt_local_realm_user(ctx, item, i) for i, item in enumerate(objects.get("localrealmusers", []), 1)
        ],
    }
