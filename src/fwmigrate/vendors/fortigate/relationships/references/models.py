"""FortiGate reference relationship models."""

from __future__ import annotations

from dataclasses import dataclass, field as dataclass_field
from enum import Enum
from typing import Any, Iterable

from ...fortios.predefined_services import is_predefined_service_reference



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

@dataclass(frozen=True, slots=True)
class ResolvedReference:
    kind: ReferenceKind
    vdom: str
    name: str
    target: Any | None

    predefined: bool = False

@dataclass(frozen=True, slots=True)
class BrokenReference:
    source_kind: str
    source_vdom: str
    source_name: str
    source_field: str

    reference: str

    expected_kinds: tuple[ReferenceKind, ...]

@dataclass(frozen=True, slots=True)
class DuplicateObject:
    kind: ReferenceKind
    vdom: str
    name: str

@dataclass(slots=True)
class ReferenceIndex:
    """
    VDOM-scoped FortiGate source-object lookup.

    Relationships are resolved without modifying source models.
    """

    objects: dict[
        ReferenceKind,
        dict[tuple[str, str], Any],
    ] = dataclass_field(default_factory=dict)

    duplicates: list[DuplicateObject] = dataclass_field(
        default_factory=list
    )
    duplicate_keys: set[tuple[ReferenceKind, str, str]] = dataclass_field(
        default_factory=set
    )

    def add(
        self,
        kind: ReferenceKind,
        *,
        vdom: str,
        name: str,
        target: Any,
    ) -> None:
        bucket = self.objects.setdefault(
            kind,
            {},
        )

        key = (
            vdom,
            name,
        )

        if key in bucket:
            duplicate_key = (kind, vdom, name)
            self.duplicates.append(DuplicateObject(kind=kind, vdom=vdom, name=name))
            self.duplicate_keys.add(duplicate_key)
            return

        bucket[key] = target

    def get(
        self,
        kind: ReferenceKind,
        *,
        vdom: str,
        name: str,
    ) -> Any | None:
        if vdom is None or (kind, vdom, name) in self.duplicate_keys:
            return None
        return self.objects.get(
            kind,
            {},
        ).get(
            (
                vdom,
                name,
            )
        )

    def resolve_any(
        self,
        *,
        vdom: str,
        name: str,
        kinds: Iterable[ReferenceKind],
    ) -> ResolvedReference | None:
        kinds = tuple(kinds)
        if vdom is None or any((kind, vdom, name) in self.duplicate_keys for kind in kinds):
            return None

        implicit = _implicit_reference(
            name,
            kinds,
        )

        if implicit is not None:
            return ResolvedReference(
                kind=implicit,
                vdom=vdom,
                name=name,
                target=None,
                predefined=True,
            )

        for kind in kinds:
            target = self.get(
                kind,
                vdom=vdom,
                name=name,
            )

            if target is not None:
                return ResolvedReference(
                    kind=kind,
                    vdom=vdom,
                    name=name,
                    target=target,
                )

        return None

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


_BUILTIN_PROFILE_KINDS = frozenset({
    ReferenceKind.AV_PROFILE,
    ReferenceKind.IPS_SENSOR,
    ReferenceKind.WEBFILTER_PROFILE,
    ReferenceKind.DNSFILTER_PROFILE,
    ReferenceKind.APPLICATION_LIST,
    ReferenceKind.SSL_SSH_PROFILE,
    ReferenceKind.FILE_FILTER_PROFILE,
    ReferenceKind.EMAILFILTER_PROFILE,
    ReferenceKind.VOIP_PROFILE,
    ReferenceKind.WAF_PROFILE,
})
_BUILTIN_PROFILE_NAMES = frozenset({
    "default", "all", "certificate-inspection", "no-inspection",
    "deep-inspection", "custom-deep-inspection", "wifi-default",
    "flow-monitor-default", "monitor-all", "sniffer-profile",
    "g-default", "g-wifi-default", "read-only", "block-high-risk",
    "g-block-high-risk", "scan", "av-monitor", "high-security",
    "web-filter-flow",
})
_BUILTIN_MONITORS = frozenset({"ping", "tcp", "udp", "http", "https"})


def _implicit_reference(
    name: str,
    kinds: tuple[ReferenceKind, ...],
) -> ReferenceKind | None:
    if ReferenceKind.ADMIN_PROFILE in kinds and name in {"super_admin", "super_admin_readonly"}:
        return ReferenceKind.ADMIN_PROFILE

    if ReferenceKind.LDB_MONITOR in kinds and name.lower() in _BUILTIN_MONITORS:
        return ReferenceKind.LDB_MONITOR

    for kind in kinds:
        if kind in _BUILTIN_PROFILE_KINDS and name in _BUILTIN_PROFILE_NAMES:
            return kind

    if (
        ReferenceKind.SERVICE in kinds
        or ReferenceKind.SERVICE_GROUP in kinds
    ):
        if is_predefined_service_reference(
            name
        ):
            return ReferenceKind.SERVICE

    if ReferenceKind.SCHEDULE in kinds or ReferenceKind.SCHEDULE_GROUP in kinds:
        if name.lower() == "always":
            return ReferenceKind.SCHEDULE

    if ReferenceKind.ADDRESS6 in kinds:
        if name.lower() in {"all", "all6"}:
            return ReferenceKind.ADDRESS6

    if ReferenceKind.MULTICAST_ADDRESS in kinds and name.lower() in {"any", "all"}:
        return ReferenceKind.MULTICAST_ADDRESS

    if (
        ReferenceKind.ADDRESS in kinds
        or ReferenceKind.ADDRESS_GROUP in kinds
    ):
        if name.lower() in {
            "all",
            "all6",
        }:
            return ReferenceKind.ADDRESS

    if (
        ReferenceKind.INTERFACE in kinds
        or ReferenceKind.ZONE in kinds
        or ReferenceKind.SDWAN_ZONE in kinds
    ):
        if name.lower() == "any":
            return ReferenceKind.INTERFACE

    return None
