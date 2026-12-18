"""Cisco FTD derived reference registration and object/identity resolution."""

from __future__ import annotations

from types import SimpleNamespace

from ..model import CiscoFTDConfig, CiscoFTDReference
from ..relationships.references import FTDReferenceKind, FTDReferenceResolver


NETWORK_KINDS = (FTDReferenceKind.NETWORK_ADDRESS, FTDReferenceKind.NETWORK_GROUP)
SERVICE_KINDS = (FTDReferenceKind.SERVICE_OBJECT, FTDReferenceKind.SERVICE_GROUP)
INTERFACE_OR_ZONE_KINDS = (FTDReferenceKind.INTERFACE, FTDReferenceKind.SECURITY_ZONE)
ANY_NETWORK_TOKENS = frozenset({"any", "any-ip", "any4", "any6"})


def build_registered_resolver(config: CiscoFTDConfig) -> FTDReferenceResolver:
    resolver = FTDReferenceResolver()
    for kind, records in (
        (FTDReferenceKind.NETWORK_ADDRESS, config.network_addresses),
        (FTDReferenceKind.ACCESS_CONTROL_POLICY, config.access_control_policies),
        (FTDReferenceKind.IDENTITY_POLICY, config.identity_policies),
        (FTDReferenceKind.ACCESS_CONTROL_DEFAULT_ACTION, config.access_control_default_actions),
        (FTDReferenceKind.NETWORK_GROUP, config.network_groups),
        (FTDReferenceKind.SERVICE_OBJECT, config.protocol_port_objects),
        (FTDReferenceKind.SERVICE_GROUP, config.port_object_groups),
        (FTDReferenceKind.SECURITY_ZONE, config.security_zones),
        (FTDReferenceKind.INTERFACE, (*config.source_interfaces, *config.device_interfaces)),
        (FTDReferenceKind.TIME_RANGE, config.time_ranges),
        (FTDReferenceKind.REALM, config.realms),
        (FTDReferenceKind.REALM_USER, config.realm_users),
        (FTDReferenceKind.LOCAL_REALM_USER, config.local_realm_users),
        (FTDReferenceKind.REALM_USER_GROUP, config.realm_user_groups),
        (FTDReferenceKind.FMC_USER_ROLE, config.fmc_user_roles),
        (FTDReferenceKind.INTRUSION_POLICY, config.intrusion_policies),
        (FTDReferenceKind.INTRUSION_RULE_GROUP, config.intrusion_rule_groups),
        (FTDReferenceKind.INTRUSION_RULE_BEHAVIOR, config.intrusion_rule_behaviors),
        (FTDReferenceKind.FILE_POLICY, config.file_policies),
        (FTDReferenceKind.DECRYPTION_POLICY, config.decryption_policies),
        (FTDReferenceKind.DNS_POLICY, config.dns_policies),
        (FTDReferenceKind.VARIABLE_SET, config.variable_sets),
        (FTDReferenceKind.SLA_MONITOR, config.sla_monitors),
        (FTDReferenceKind.VPN_ENDPOINT, config.s2s_vpn_endpoints),
        (FTDReferenceKind.IKE_POLICY, config.ike_policies),
        (FTDReferenceKind.IPSEC_PROPOSAL, config.ipsec_proposals),
        (FTDReferenceKind.APPLICATION, config.applications),
        (FTDReferenceKind.URL_CATEGORY, config.url_categories),
        (FTDReferenceKind.VLAN_OBJECT, config.vlan_objects),
        (FTDReferenceKind.VIRTUAL_ROUTER, config.virtual_routers),
        (FTDReferenceKind.ADDRESS_POOL, config.address_pools),
        (FTDReferenceKind.CERTIFICATE, config.certificates),
        (FTDReferenceKind.CERTIFICATE_MAP, config.certificate_maps),
        (FTDReferenceKind.GROUP_POLICY, config.group_policies),
        (FTDReferenceKind.PREFILTER_POLICY, config.prefilter_policies),
        (FTDReferenceKind.PREFILTER_RULE, config.prefilter_rules),
        (FTDReferenceKind.NETWORK_ANALYSIS_POLICY, config.network_analysis_policies),
        (FTDReferenceKind.RAVPN_CONNECTION_PROFILE, config.ra_vpn_connection_profiles),
    ):
        resolver.register(kind, records)
    si_families = {"customsiurllists", "customsiiplists", "siurllists", "siurlfeeds", "siiplists", "siipfeeds"}
    resolver.register(
        FTDReferenceKind.SECURITY_INTELLIGENCE_SOURCE,
        [item for item in config.native_resources if item.source_attributes.get("resource_type") in si_families
         or item.source_attributes.get("resource_type") in {"IPListObject", "URLListObject", "DNSListObject", "SHAListObject"}],
    )
    resolver.register(FTDReferenceKind.URL_OBJECT,
                      [item for item in config.native_resources if item.source_attributes.get("resource_type") == "URLObject"])
    if config.source_plane == "fmc-backup":
        metadata = config.source_metadata
        owner = SimpleNamespace(source_plane="fmc-backup-lina", domain_id=None,
                                source_context=f"archive:{metadata.get('archive_id')}/revision:{metadata.get('revision')}")
        for item in metadata.get("native_unmapped_definitions", ()):
            native = SimpleNamespace(source_plane="fmc-backup", domain_id=item["domain_id"],
                                     source_context=owner.source_context)
            kind = {"CloudCategory": FTDReferenceKind.URL_CATEGORY,
                    "NGFWInterface": FTDReferenceKind.INTERFACE,
                    "NetworkObject": FTDReferenceKind.NETWORK_GROUP if item["group"]
                    else FTDReferenceKind.NETWORK_ADDRESS}[item["kind"]]
            resolver.register_unavailable(kind, item["source_id"], native,
                                          evidence={"type": item["kind"], "reason": item["reason"]})
        for item in metadata.get("lina_unmapped_definitions", ()):
            kind = FTDReferenceKind.NETWORK_ADDRESS if item["kind"] == "network" else FTDReferenceKind.SERVICE_OBJECT
            resolver.register_unavailable(kind, item["reference_id"], owner,
                                          evidence={"line": item["line"], "reason": item["reason"]})
    return resolver


def resolve_identity_and_group_references(resolver: FTDReferenceResolver, config: CiscoFTDConfig) -> None:
    resolve = resolver.resolve
    for collection, relationship_type in (
        (config.realm_users, "realm-user-to-realm"),
        (config.realm_user_groups, "realm-group-to-realm"),
        (config.local_realm_users, "local-realm-user-to-realm"),
    ):
        for item in collection:
            if item.realm is not None:
                resolve(item, "realm", item.realm, (FTDReferenceKind.REALM,), relationship_type=relationship_type)
    for item in config.realm_users:
        for group in item.groups or []:
            resolve(
                item,
                "groups",
                group,
                (FTDReferenceKind.REALM_USER_GROUP,),
                relationship_type="realm-user-to-group",
            )
    for item in config.fmc_users:
        for role in item.roles or []:
            resolve(
                item,
                "roles",
                role,
                (FTDReferenceKind.FMC_USER_ROLE,),
                relationship_type="fmc-user-to-role",
            )

    for group in config.network_groups:
        for member in group.members or []:
            resolve(group, "members", member, NETWORK_KINDS)
    for group in config.port_object_groups:
        for member in group.members or []:
            resolve(group, "members", member, SERVICE_KINDS)
    if config.source_plane == "fmc-backup":
        for resource in config.native_resources:
            if resource.source_attributes.get("resource_type") == "URLObject":
                for ident in resource.raw_extra.get("member_ids") or []:
                    resolve(resource, "members", CiscoFTDReference(source_id=ident), (FTDReferenceKind.URL_OBJECT,))
    resolver.detect_group_cycles(config.network_groups, FTDReferenceKind.NETWORK_GROUP)
    resolver.detect_group_cycles(config.port_object_groups, FTDReferenceKind.SERVICE_GROUP)

    for override in config.network_address_overrides:
        if override.parent is not None:
            resolve(override, "parent", override.parent, (FTDReferenceKind.NETWORK_ADDRESS,))
