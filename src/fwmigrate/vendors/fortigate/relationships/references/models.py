"""FortiGate reference relationship models."""

from __future__ import annotations

from dataclasses import dataclass, field as dataclass_field
from enum import Enum
from typing import Any, Iterable

from ...fortios.predefined_services import is_predefined_service_reference



from ...model.common.scope import FGSourceScope, source_scope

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

@dataclass(frozen=True, slots=True)
class DuplicateObject:
    kind: ReferenceKind
    vdom: str
    name: str

@dataclass(frozen=True, slots=True)
class ScopedReferenceKey:
    scope: FGSourceScope
    kind: ReferenceKind
    name: str


def reference_scope_for(obj, *, interface: bool = False) -> FGSourceScope:
    """Return visibility scope, keeping interface ownership separate from CLI location."""
    lexical = getattr(obj, "source_scope", None)
    if lexical is None:
        lexical = source_scope(getattr(obj, "cli_scope", "vdom"),
                               getattr(obj, "cli_vdom", getattr(obj, "vdom", None))
                               if getattr(obj, "cli_scope", "vdom") != "global" else None)
    if interface:
        if lexical.kind == "unknown":
            return lexical
        owner = getattr(obj, "vdom", None)
        if lexical.kind == "global" and "vdom" not in getattr(obj, "explicit_fields", set()):
            return FGSourceScope(kind="unknown")
        return source_scope("vdom", owner) if owner else FGSourceScope(kind="unknown")
    return lexical


def owned_vdom(obj) -> str | None:
    """Return an established VDOM owner, including explicit interface ownership."""
    from ...model.network.interface import FGInterface
    return reference_scope_for(obj, interface=isinstance(obj, FGInterface)).vdom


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

    scoped_objects: dict[ScopedReferenceKey, Any] = dataclass_field(default_factory=dict)
    scoped_duplicates: set[ScopedReferenceKey] = dataclass_field(default_factory=set)

    def add(
        self,
        kind: ReferenceKind,
        *,
        vdom: str | None,
        name: str,
        target: Any,
        scope: FGSourceScope | None = None,
    ) -> None:
        scope = scope or source_scope("vdom", vdom)
        if scope.kind == "unknown" or not name:
            return
        scoped_key = ScopedReferenceKey(scope, kind, name)
        if scoped_key in self.scoped_objects:
            self.scoped_duplicates.add(scoped_key)
            label = scope.vdom if scope.kind == "vdom" else "global"
            self.duplicates.append(DuplicateObject(kind=kind, vdom=label, name=name))
            if scope.kind == "vdom":
                self.duplicate_keys.add((kind, scope.vdom, name))
            return
        self.scoped_objects[scoped_key] = target
        if scope.kind != "vdom":
            return
        vdom = scope.vdom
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

    def lookup(self, kind: ReferenceKind, *, scope: FGSourceScope, name: str):
        """Return a status and target for an exact visibility scope."""
        if scope.kind == "unknown":
            return "Scope unverified", None
        key = ScopedReferenceKey(scope, kind, name)
        if key in self.scoped_duplicates:
            return "Ambiguous", None
        target = self.scoped_objects.get(key)
        return ("Resolved", target) if target is not None else ("Missing", None)

    def get(self, kind: ReferenceKind, *, vdom: str | None, name: str) -> Any | None:
        return self.lookup(kind, scope=source_scope("vdom", vdom), name=name)[1]

    def resolve_any(self, *, vdom: str | None, name: str,
                    kinds: Iterable[ReferenceKind]) -> ResolvedReference | None:
        return self.resolve_any_in_scope(scope=source_scope("vdom", vdom), name=name, kinds=kinds)

    def resolve_any_in_scope(self, *, scope: FGSourceScope, name: str,
                             kinds: Iterable[ReferenceKind]) -> ResolvedReference | None:
        if scope.kind == "unknown":
            return None
        kinds = tuple(kinds)
        matches = []
        for kind in kinds:
            status, target = self.lookup(kind, scope=scope, name=name)
            if status == "Ambiguous":
                return None
            if status == "Resolved":
                matches.append(ResolvedReference(kind, scope.vdom, name, target))
        if len(matches) == 1:
            return matches[0]
        if matches:
            return None
        # Built-ins are VDOM policy selectors, never global object visibility.
        implicit = _implicit_reference(name, kinds) if scope.kind == "vdom" else None
        return ResolvedReference(implicit, scope.vdom, name, None, True) if implicit else None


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
