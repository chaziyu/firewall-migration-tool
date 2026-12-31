"""FortiGate reference relationship models."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from ...model.common.scope import FGSourceScope
from ...model.common.source_identity import FGSourceIdentity

class ReferenceKind(str, Enum):
    INTERFACE = "interface"
    ZONE = "zone"

    ADDRESS = "address"
    PROXY_ADDRESS = "proxy_address"
    ADDRESS6 = "address6"
    ADDRESS_GROUP = "address_group"
    ADDRESS_GROUP6 = "address_group6"
    MULTICAST_ADDRESS = "multicast_address"
    WILDCARD_FQDN = "wildcard_fqdn"
    EXTERNAL_ADDRESS = "external_address"

    SERVICE = "service"
    SERVICE_GROUP = "service_group"
    SCHEDULE = "schedule"
    SCHEDULE_GROUP = "schedule_group"

    VIP = "vip"
    VIP6 = "vip6"
    VIP_GROUP = "vip_group"
    VIP_GROUP6 = "vip_group6"

    IP_POOL = "ip_pool"
    IP_POOL6 = "ip_pool6"

    LOCAL_USER = "local_user"
    USER_GROUP = "user_group"
    FSSO_GROUP = "fsso_group"
    FSSO_SERVER = "fsso_server"

    SSL_VPN_PORTAL = "ssl_vpn_portal"

    PROFILE_GROUP = "profile_group"
    PROTOCOL_OPTIONS = "protocol_options"
    PER_IP_SHAPER = "per_ip_shaper"
    IPS_SENSOR = "ips_sensor"
    ADMIN_PROFILE = "admin_profile"

    AV_PROFILE = "av_profile"
    WEBFILTER_PROFILE = "webfilter_profile"
    DNSFILTER_PROFILE = "dnsfilter_profile"
    APPLICATION_LIST = "application_list"
    SSL_SSH_PROFILE = "ssl_ssh_profile"
    FILE_FILTER_PROFILE = "file_filter_profile"
    EMAILFILTER_PROFILE = "emailfilter_profile"
    VOIP_PROFILE = "voip_profile"
    WAF_PROFILE = "waf_profile"
    DLP_PROFILE = "dlp_profile"
    DLP_SENSOR = "dlp_sensor"
    DLP_DICTIONARY = "dlp_dictionary"
    DLP_DATA_TYPE = "dlp_data_type"
    DLP_FILEPATTERN = "dlp_filepattern"
    AUTOMATION_TRIGGER = "automation_trigger"
    AUTOMATION_ACTION = "automation_action"
    AUTH_SCHEME = "auth_scheme"
    TRAFFIC_SHAPER = "traffic_shaper"
    INTERNET_SERVICE_NAME = "internet_service_name"
    LDB_MONITOR = "ldb_monitor"

    LDAP_SERVER = "ldap_server"
    RADIUS_SERVER = "radius_server"
    TACACS_SERVER = "tacacs_server"
    SAML_SERVER = "saml_server"

    IPSEC_PHASE1 = "ipsec_phase1"
    IPSEC_POLICY_PHASE1 = "ipsec_policy_phase1"

    WTP_PROFILE = "wtp_profile"
    SWITCH_PORT_POLICY = "switch_port_policy"
    SWITCH_LLDP_PROFILE = "switch_lldp_profile"
    SWITCH_QOS_POLICY = "switch_qos_policy"
    SWITCH_VLAN_POLICY = "switch_vlan_policy"
    MANAGED_SWITCH = "managed_switch"
    MANAGED_SWITCH_PORT = "managed_switch_port"

    SDWAN_MEMBER = "sdwan_member"
    SDWAN_HEALTH_CHECK = "sdwan_health_check"
    SDWAN_ZONE = "sdwan_zone"
    SDWAN_HEALTH_CHECK_SLA = "sdwan_health_check_sla"


class ResolutionStatus(str, Enum):
    RESOLVED = "Resolved"
    MISSING = "Missing"
    AMBIGUOUS = "Ambiguous"
    SCOPE_UNVERIFIED = "Scope unverified"

@dataclass(frozen=True, slots=True)
class ResolvedReference:
    kind: ReferenceKind
    vdom: str | None
    name: str
    target: Any | None

    predefined: bool = False

@dataclass(frozen=True, slots=True)
class BrokenReference:
    source_kind: str
    source_vdom: str | None
    source_name: str
    source_field: str

    reference: str

    expected_kinds: tuple[ReferenceKind, ...]
    resolution_status: str = "Missing"
    source_identity: FGSourceIdentity | None = field(default=None, repr=False, compare=False, metadata={"snapshot": False})
    source_occurrence: int | None = field(default=None, repr=False, compare=False, metadata={"snapshot": False})

@dataclass(frozen=True, slots=True)
class DuplicateObject:
    kind: ReferenceKind
    vdom: str
    name: str

@dataclass(frozen=True, slots=True)
class ReferenceKey:
    """One visible name; optional parent identity scopes native child keys."""

    scope: FGSourceScope
    kind: ReferenceKind
    name: str
    parent: FGSourceIdentity | None = None


@dataclass(frozen=True, slots=True)
class ReferenceCandidate:
    """One registered occurrence, retaining identity-unavailable candidates."""

    target: Any
    identity: FGSourceIdentity | None = None


@dataclass(frozen=True, slots=True)
class ReferenceResolution:
    """Typed result for a scope-aware lookup.

    Each tuple position represents a candidate occurrence. ``None`` records an
    unavailable source identity without dropping or merging that occurrence.
    """

    status: ResolutionStatus
    kind: ReferenceKind | None = None
    target: Any | None = None
    target_identity: FGSourceIdentity | None = None
    predefined: bool = False
    candidates: tuple[FGSourceIdentity | None, ...] = ()

    @property
    def candidate_count(self) -> int:
        return len(self.candidates)


@dataclass(frozen=True, slots=True)
class RemoteGroupMatch:
    server_name: str | None
    group_name: str | None
    is_ldap: bool

@dataclass(frozen=True, slots=True)
class AdministratorRemoteGroupResolution:
    status: str
    resolved_name: str | None = None
    resolved_vdom: str | None = None
    matches: tuple[RemoteGroupMatch, ...] = ()
    ldap_matches: tuple[RemoteGroupMatch, ...] = ()
