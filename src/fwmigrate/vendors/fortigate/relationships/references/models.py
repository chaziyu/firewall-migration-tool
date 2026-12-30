"""FortiGate reference relationship models."""

from __future__ import annotations

from dataclasses import dataclass, field as dataclass_field
from enum import Enum
from typing import Any, Iterable

from ...model.common.scope import FGSourceScope, source_scope
from ...model.common.source_identity import FGSourceIdentity
from .scope import owned_vdom as owned_vdom, reference_scope_for as reference_scope_for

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


def _source_identity(target: Any) -> FGSourceIdentity | None:
    candidate_identity = getattr(target, "source_identity", None)
    return candidate_identity if isinstance(candidate_identity, FGSourceIdentity) else None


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


@dataclass(slots=True)
class ReferenceIndex:
    """
    VDOM-scoped FortiGate source-object lookup.

    Relationships are resolved without modifying source models.
    """

    # These legacy projections remain dataclass fields so existing serialized
    # DerivedViews fingerprints and compatibility consumers keep their shape.
    objects: dict[ReferenceKind, dict[tuple[str, str], Any]] = dataclass_field(default_factory=dict)
    duplicates: list[DuplicateObject] = dataclass_field(default_factory=list)
    duplicate_keys: set[tuple[ReferenceKind, str, str]] = dataclass_field(default_factory=set)
    scoped_objects: dict[ScopedReferenceKey, Any] = dataclass_field(default_factory=dict)
    scoped_duplicates: set[ScopedReferenceKey] = dataclass_field(default_factory=set)
    _candidates_by_key: dict[ReferenceKey, list[ReferenceCandidate]] = dataclass_field(
        default_factory=dict,
        init=False,
        repr=False,
        compare=False,
        metadata={"snapshot": False},
    )
    _candidates_by_name: dict[tuple[FGSourceScope, ReferenceKind, str], list[ReferenceCandidate]] = dataclass_field(
        default_factory=dict,
        init=False,
        repr=False,
        compare=False,
        metadata={"snapshot": False},
    )
    _candidate_occurrences: list[tuple[ReferenceKey, ReferenceCandidate]] = dataclass_field(
        default_factory=list,
        init=False,
        repr=False,
        compare=False,
        metadata={"snapshot": False},
    )

    def __post_init__(self) -> None:
        # These maps are the canonical resolution store. Their dataclass
        # metadata keeps them out of stable snapshot projections.
        for key, target in self.scoped_objects.items():
            candidate = ReferenceCandidate(target, _source_identity(target))
            reference_key = ReferenceKey(key.scope, key.kind, key.name)
            self._candidates_by_key.setdefault(reference_key, []).append(candidate)
            self._candidates_by_name.setdefault((key.scope, key.kind, key.name), []).append(candidate)
            self._candidate_occurrences.append((reference_key, candidate))

    def add(
        self,
        kind: ReferenceKind,
        *,
        vdom: str | None,
        name: str,
        target: Any,
        scope: FGSourceScope | None = None,
        parent: FGSourceIdentity | None = None,
        target_identity: FGSourceIdentity | None = None,
    ) -> None:
        scope = scope or source_scope("vdom", vdom)
        if scope.kind == "unknown" or not name:
            return
        identity = target_identity if target_identity is not None else _source_identity(target)
        key = ReferenceKey(scope, kind, name, parent)
        candidate = ReferenceCandidate(target, identity)
        self._candidates_by_key.setdefault(key, []).append(candidate)
        name_key = (scope, kind, name)
        name_candidates = self._candidates_by_name.setdefault(name_key, [])
        is_duplicate = bool(name_candidates)
        name_candidates.append(candidate)
        self._candidate_occurrences.append((key, candidate))

        scoped_key = ScopedReferenceKey(scope, kind, name)
        self.scoped_objects.setdefault(scoped_key, target)
        if is_duplicate:
            label = scope.vdom if scope.kind == "vdom" else "global"
            self.duplicates.append(DuplicateObject(kind=kind, vdom=label, name=name))
            self.scoped_duplicates.add(scoped_key)
            if scope.kind == "vdom":
                self.duplicate_keys.add((kind, scope.vdom, name))

        if scope.kind == "vdom":
            self.objects.setdefault(kind, {}).setdefault((scope.vdom, name), target)

    def iter_candidates(self):
        """Iterate canonical candidate occurrences in registration order."""
        return iter(self._candidate_occurrences)

    def _candidates_for(
        self,
        kind: ReferenceKind,
        *,
        scope: FGSourceScope,
        name: str,
        parent: FGSourceIdentity | None = None,
    ) -> tuple[ReferenceCandidate, ...]:
        if parent is not None:
            return tuple(self._candidates_by_key.get(ReferenceKey(scope, kind, name, parent), ()))
        return tuple(self._candidates_by_name.get((scope, kind, name), ()))

    def lookup(
        self,
        kind: ReferenceKind,
        *,
        scope: FGSourceScope,
        name: str,
        parent: FGSourceIdentity | None = None,
    ) -> tuple[str, Any | None]:
        """Return the legacy string status and target for an exact scope."""
        if scope.kind == "unknown":
            return ResolutionStatus.SCOPE_UNVERIFIED.value, None
        candidates = tuple(
            candidate for candidate in self._candidates_for(kind, scope=scope, name=name, parent=parent)
            if candidate.target is not None
        )
        if len(candidates) > 1:
            return ResolutionStatus.AMBIGUOUS.value, None
        if candidates:
            return ResolutionStatus.RESOLVED.value, candidates[0].target
        return ResolutionStatus.MISSING.value, None

    def resolve(
        self,
        *,
        scope: FGSourceScope,
        name: str,
        kinds: Iterable[ReferenceKind],
        parent: FGSourceIdentity | None = None,
    ) -> ReferenceResolution:
        """Return the canonical typed result for one or more allowed kinds."""
        from .resolver import resolve_reference

        return resolve_reference(
            self,
            scope=scope,
            name=name,
            kinds=tuple(kinds),
            parent=parent,
            resolution_type=ReferenceResolution,
            status_type=ResolutionStatus,
        )

    def get(
        self,
        kind: ReferenceKind,
        *,
        vdom: str | None,
        name: str,
        parent: FGSourceIdentity | None = None,
    ) -> Any | None:
        return self.lookup(kind, scope=source_scope("vdom", vdom), name=name, parent=parent)[1]

    def resolve_any(
        self,
        *,
        vdom: str | None,
        name: str,
        kinds: Iterable[ReferenceKind],
        parent: FGSourceIdentity | None = None,
    ) -> ResolvedReference | None:
        return self.resolve_any_in_scope(
            scope=source_scope("vdom", vdom), name=name, kinds=kinds, parent=parent,
        )

    def resolve_any_in_scope(
        self,
        *,
        scope: FGSourceScope,
        name: str,
        kinds: Iterable[ReferenceKind],
        parent: FGSourceIdentity | None = None,
    ) -> ResolvedReference | None:
        resolution = self.resolve(scope=scope, name=name, kinds=kinds, parent=parent)
        if resolution.status is not ResolutionStatus.RESOLVED or resolution.kind is None:
            return None
        return ResolvedReference(
            resolution.kind,
            scope.vdom,
            name,
            resolution.target,
            resolution.predefined,
        )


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
