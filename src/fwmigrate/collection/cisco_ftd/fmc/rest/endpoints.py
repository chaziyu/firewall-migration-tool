"""Endpoint contracts and resource definitions for on-premises Cisco FMC REST collection."""

from dataclasses import dataclass
from urllib.parse import urlparse


@dataclass(frozen=True)
class EndpointSpec:
    """Contract describing an on-premises Cisco FMC REST endpoint."""

    resource: str
    path: str
    scope: str
    response_type: str = "paginated"
    supports_expanded: bool = True
    required: bool = True
    detail_fields: tuple[tuple[str, ...], ...] = ()
    default_limit: int | None = None


DOMAIN_OBJECTS = {
    "networkaddresses": "object/networkaddresses?expanded=true",
    "network_address_overrides": "object/networkaddressoverrides?expanded=true",
    "networkgroups": "object/networkgroups?expanded=true",
    "protocolportobjects": "object/protocolportobjects?expanded=true",
    "portobjectgroups": "object/portobjectgroups?expanded=true",
    "securityzones": "object/securityzones?expanded=true",
    "interfacegroups": "object/interfacegroups?expanded=true",
    "applications": "object/applications?expanded=true",
    "timeranges": "object/timeranges?expanded=true",
    "realms": "object/realms",
    "realmusergroups": "object/realmusergroups",
    "realmusers": "object/realmusers",
    "localrealmusers": "object/localrealmusers",
    "slamonitors": "object/slamonitors",
    "dhcpipv6pools": "object/dhcpipv6pools",
    "ipv4addresspools": "object/ipv4addresspools",
    "ipv6addresspools": "object/ipv6addresspools",
    "grouppolicies": "object/grouppolicies",
    "certificatemaps": "object/certificatemaps",
    "certenrollments": "object/certenrollments",
    "internalcertificates": "object/internalcertificates",
    "ikev1policies": "object/ikev1policies",
    "ikev2policies": "object/ikev2policies",
    "ikev1ipsecproposals": "object/ikev1ipsecproposals",
    "ikev2ipsecproposals": "object/ikev2ipsecproposals",
    "customsiurllists": "object/customsiurllists",
    "customsiiplists": "object/customsiiplists",
    "siurllists": "object/siurllists",
    "siurlfeeds": "object/siurlfeeds",
    "variablesets": "object/variablesets",
    "urlcategories": "object/urlcategories",
}

DOMAIN_POLICIES = {
    "filepolicies": "policy/filepolicies",
    "decryptionpolicies": "policy/decryptionpolicies",
    "dnspolicies": "policy/dnspolicies",
    "intrusionpolicies": "policy/intrusionpolicies",
    "s2svpns": "policy/ftds2svpns",
    "ravpns": "policy/ravpns",
    "prefilterpolicies": "policy/prefilterpolicies",
    "identitypolicies": "policy/identitypolicies",
    "networkanalysispolicies": "policy/networkanalysispolicies",
}

DOMAIN_ADMINISTRATION = {
    "fmc_users": "users/users",
    "fmc_roles": "users/authroles",
}

POLICY_CHILDREN = {
    "filepolicies": ("rules", "filerules?expanded=true"),
    "decryptionpolicies": ("rules", "decryptionpolicyrules?expanded=true"),
    "dnspolicies": ("rules", "allowdnsrules?expanded=true"),
    "intrusionpolicies": ("rule_groups", "intrusionrulegroups?expanded=true"),
    "s2svpns": ("endpoints", "endpoints"),
    "ravpns": ("connection_profiles", "connectionprofiles?expanded=true"),
    "prefilterpolicies": ("rules", "prefilterrules?expanded=true"),
    "networkanalysispolicies": ("inspectorconfigs", "inspectorconfigs?expanded=true"),
}

DETAIL_FIELDS = {
    "networkaddresses": (("value",), ("type",)),
    "networkaddressoverrides": (("overrides",), ("value",), ("type",)),
    "networkgroups": (("objects", "members"),),
    "portobjectgroups": (("objects", "members"),),
    "securityzones": (("interfaces",),),
    "interfacegroups": (("interfaces", "members"),),
    "policyassignments": (("policy",), ("targets",)),
    "accesspolicies": (("defaultAction",),),
    "devicerecords": (("type",),),
    "accessrules": (("action",),),
    "intrusionrules": (("ruleId", "sid"),),
    "ipv4staticroutes": (
        ("selectedNetworks", "network", "destination"),
        ("gateway", "gatewayAddress", "interfaceName", "interface"),
    ),
    "ipv6staticroutes": (
        ("selectedNetworks", "network", "destination"),
        ("gateway", "gatewayAddress", "interfaceName", "interface"),
    ),
}

# These list resources use the generic FMC {items, paging} envelope.
# Aggregate endpoints need subtype-specific detail APIs and are left as list evidence.
ENDPOINT_CONTRACTS = {
    "networkaddresses": ("items", None),
    "networkaddressoverrides": ("items", None),
    "ftdallinterfaces": ("items", None),
    "dhcpserver": ("singleton-or-items", None),
    "dhcprelaysettings": ("singleton-or-items", None),
}

ENDPOINT_SPECS = {
    "server_version": EndpointSpec(
        resource="server_version",
        path="/api/fmc_platform/v1/info/serverversion",
        scope="platform",
        response_type="paginated",
        supports_expanded=False,
        required=False,
    ),
    "devicerecords": EndpointSpec(
        resource="devicerecords",
        path="devices/devicerecords",
        scope="domain",
        response_type="paginated",
        supports_expanded=True,
        required=True,
        detail_fields=DETAIL_FIELDS["devicerecords"],
    ),
    "devicegrouprecords": EndpointSpec(
        resource="devicegrouprecords",
        path="devicegroups/devicegrouprecords",
        scope="domain",
        response_type="paginated",
        supports_expanded=True,
        required=False,
    ),
    "ftddevicehapairs": EndpointSpec(
        resource="ftddevicehapairs",
        path="devicehapairs/ftddevicehapairs",
        scope="domain",
        response_type="paginated",
        supports_expanded=True,
        required=False,
    ),
    "ftddeviceclusters": EndpointSpec(
        resource="ftddeviceclusters",
        path="deviceclusters/ftddeviceclusters",
        scope="domain",
        response_type="paginated",
        supports_expanded=True,
        required=False,
    ),
    "policyassignments": EndpointSpec(
        resource="policyassignments",
        path="assignment/policyassignments",
        scope="domain",
        response_type="paginated",
        supports_expanded=True,
        required=True,
        detail_fields=DETAIL_FIELDS["policyassignments"],
    ),
    "accesspolicies": EndpointSpec(
        resource="accesspolicies",
        path="policy/accesspolicies",
        scope="domain",
        response_type="paginated",
        supports_expanded=True,
        required=True,
        detail_fields=DETAIL_FIELDS["accesspolicies"],
    ),
    "accessrules": EndpointSpec(
        resource="accessrules",
        path="policy/accesspolicies/{policy_id}/accessrules",
        scope="policy",
        response_type="paginated",
        supports_expanded=True,
        required=True,
        detail_fields=DETAIL_FIELDS["accessrules"],
    ),
    "inheritancesettings": EndpointSpec(
        resource="inheritancesettings",
        path="policy/accesspolicies/{policy_id}/inheritancesettings",
        scope="policy",
        response_type="paginated",
        supports_expanded=True,
        required=False,
    ),
    "defaultactions": EndpointSpec(
        resource="defaultactions",
        path="policy/accesspolicies/{policy_id}/defaultactions",
        scope="policy",
        response_type="paginated",
        supports_expanded=True,
        required=True,
    ),
    "ftdnatpolicies": EndpointSpec(
        resource="ftdnatpolicies",
        path="policy/ftdnatpolicies",
        scope="domain",
        response_type="paginated",
        supports_expanded=False,
        required=True,
    ),
    "manualnatrules": EndpointSpec(
        resource="manualnatrules",
        path="policy/ftdnatpolicies/{policy_id}/manualnatrules",
        scope="policy",
        response_type="paginated",
        supports_expanded=True,
        required=True,
    ),
    "autonatrules": EndpointSpec(
        resource="autonatrules",
        path="policy/ftdnatpolicies/{policy_id}/autonatrules",
        scope="policy",
        response_type="paginated",
        supports_expanded=True,
        required=True,
    ),
    "networkaddresses": EndpointSpec(
        resource="networkaddresses",
        path="object/networkaddresses",
        scope="domain",
        response_type="aggregate",
        supports_expanded=True,
        required=True,
        detail_fields=DETAIL_FIELDS["networkaddresses"],
    ),
    "networkaddressoverrides": EndpointSpec(
        resource="networkaddressoverrides",
        path="object/networkaddressoverrides",
        scope="domain",
        response_type="aggregate",
        supports_expanded=True,
        required=False,
        detail_fields=DETAIL_FIELDS["networkaddressoverrides"],
    ),
    "ftdallinterfaces": EndpointSpec(
        resource="ftdallinterfaces",
        path="devices/devicerecords/{device_id}/ftdallinterfaces",
        scope="device",
        response_type="aggregate",
        supports_expanded=False,
        required=True,
    ),
    "dhcpserver": EndpointSpec(
        resource="dhcpserver",
        path="devices/devicerecords/{device_id}/dhcp/dhcpserver",
        scope="device",
        response_type="singleton-or-items",
        supports_expanded=False,
        required=False,
    ),
    "dhcprelaysettings": EndpointSpec(
        resource="dhcprelaysettings",
        path="devices/devicerecords/{device_id}/dhcp/dhcprelaysettings",
        scope="device",
        response_type="singleton-or-items",
        supports_expanded=False,
        required=False,
    ),
    "deployabledevices": EndpointSpec(
        resource="deployabledevices",
        path="deployment/deployabledevices",
        scope="domain",
        response_type="paginated",
        supports_expanded=False,
        required=False,
    ),
    "deployments": EndpointSpec(
        resource="deployments",
        path="deployment/deployabledevices/{device_id}/deployments",
        scope="device",
        response_type="paginated",
        supports_expanded=False,
        required=False,
    ),
}

COVERAGE_METADATA = {
    "address_objects": {"status": "SUPPORTED", "source": "objects/networkaddresses"},
    "network_address_overrides": {"status": "SUPPORTED", "source": "objects/networkaddressoverrides"},
    "policy_assignments": {"status": "SUPPORTED", "source": "assignment/policyassignments"},
    "address_groups": {"status": "SUPPORTED", "source": "objects/networkgroups"},
    "nat_source_translation": {"status": "SUPPORTED", "source": "FTD NAT policies/rules; RA VPN address pools remain separate objects"},
    "access_control_policy": {"status": "SUPPORTED", "source": "access_policies"},
    "inspection_policies": {"status": "SUPPORTED", "source": "filepolicies, decryptionpolicies, dnspolicies"},
    "time_ranges": {"status": "SUPPORTED", "source": "objects/timeranges"},
    "service_objects_and_groups": {"status": "SUPPORTED", "source": "protocolportobjects and portobjectgroups"},
    "nat_destination_translation": {"status": "SUPPORTED", "source": "FTD NAT policies/rules"},
    "nat_destination_grouping": {
        "status": "SOURCE_ONLY",
        "reason": "Cisco exposes NAT rules and referenced objects; no synthetic VIP-group source object is created.",
    },
    "ips": {"status": "SUPPORTED", "source": "intrusionpolicies with configured intrusion rules"},
    "static_routes": {"status": "SUPPORTED", "source": "device global and virtual-router resources"},
    "fmc_user_roles": {"status": "SUPPORTED", "source": "FMC auth roles"},
    "fmc_users": {"status": "SUPPORTED", "source": "FMC users and roles; device CLI users are a separate source plane"},
    "dhcp": {"status": "SUPPORTED", "source": "device DHCP server and relay settings"},
    "routing_and_path_selection": {"status": "SUPPORTED", "source": "interfaces, virtual routers, PBR, ECMP, SLA monitors and VPN resources"},
    "security_zones": {"status": "SUPPORTED", "source": "objects/securityzones"},
    "realm_user_groups": {"status": "SUPPORTED", "source": "realms and realmusergroups"},
    "local_realm_users": {"status": "SUPPORTED", "source": "objects/localrealmusers"},
    "site_to_site_vpn": {"status": "SUPPORTED", "source": "s2svpns and nested resources"},
    "remote_access_vpn": {"status": "SUPPORTED", "source": "ravpns, address pools, group policies and nested resources"},
    "fmc_cli_users": {"status": "UNAVAILABLE", "reason": "No verified FMC REST endpoint exposes per-device FTD CLI users."},
}


def detail_fields_for(path, detail_fields=None):
    """Return required detail-field tuples for the endpoint identified by path."""
    mapping = DETAIL_FIELDS if detail_fields is None else detail_fields
    endpoint = urlparse(path).path.rstrip("/").rsplit("/", 1)[-1]
    if endpoint == "accesspolicies" and "/accessrules/" not in path and "/defaultactions/" not in path:
        return mapping["accesspolicies"]
    return next((fields for name, fields in mapping.items() if endpoint == name), ())


def is_singleton_endpoint(path, endpoint_contracts=None):
    """Return True if the endpoint contract permits a singleton object response."""
    contracts = ENDPOINT_CONTRACTS if endpoint_contracts is None else endpoint_contracts
    endpoint = urlparse(path).path.rstrip("/").rsplit("/", 1)[-1]
    if endpoint in ENDPOINT_SPECS and ENDPOINT_SPECS[endpoint].response_type in {"singleton", "singleton-or-items"}:
        return True
    return contracts.get(endpoint, (None, None))[0] == "singleton-or-items"
