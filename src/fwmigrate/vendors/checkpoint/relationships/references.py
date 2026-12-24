"""Typed, read-only Check Point reference resolution."""

from __future__ import annotations

from dataclasses import dataclass, field as dataclass_field
from enum import Enum
from typing import Any, Iterable

from ..model.common import CheckPointObjectReference, CheckPointSourceObject
from ..model.source import CheckPointConfig


class CPReferenceKind(str, Enum):
    HOST = "host"; NETWORK = "network"; ADDRESS_RANGE = "address_range"; ADDRESS = "address"
    GROUP = "group"; GROUP_WITH_EXCLUSION = "group_with_exclusion"; SERVICE = "service"; SERVICE_GROUP = "service_group"
    TIME = "time"; TIME_GROUP = "time_group"; SECURITY_ZONE = "security_zone"; USER = "user"; USER_GROUP = "user_group"
    ACCESS_ROLE = "access_role"; PERMISSION_PROFILE = "permission_profile"; ADMINISTRATOR = "administrator"; GATEWAY = "gateway"; CLUSTER = "cluster"
    INTEROPERABLE_DEVICE = "interoperable_device"; VPN_COMMUNITY = "vpn_community"; VPN_DOMAIN = "vpn_domain"
    APPLICATION_SITE = "application_site"
    POLICY_PACKAGE = "policy_package"; ACCESS_LAYER = "access_layer"; ACCESS_SECTION = "access_section"; ACCESS_RULE = "access_rule"
    THREAT_PROFILE = "threat_profile"; THREAT_LAYER = "threat_layer"; THREAT_RULE = "threat_rule"; HTTPS_INSPECTION_RULE = "https_inspection_rule"


@dataclass(frozen=True, slots=True)
class CPResolvedReference:
    reference: str; target: CheckPointSourceObject | None; kind: CPReferenceKind | None; scope: str | None
    status: str = "resolved"; source_field: str | None = None


@dataclass(frozen=True, slots=True)
class CPBrokenReference:
    source: Any | None; source_field: str; reference: str; expected_kinds: tuple[CPReferenceKind, ...] = ()
    status: str = "missing"; scope: str | None = None; message: str | None = None


@dataclass(frozen=True, slots=True)
class CPDuplicateObject:
    key: str; kind: CPReferenceKind | None; scope: str | None; objects: tuple[CheckPointSourceObject, ...]


@dataclass(frozen=True, slots=True)
class CPMembership:
    owner: CheckPointSourceObject; source_field: str; member_reference: str
    resolved_target: CheckPointSourceObject | None; resolved_kind: CPReferenceKind | None; scope: str | None
    status: str = "resolved"; issue: CPBrokenReference | None = None


CPRelationshipIssue = CPBrokenReference


def _scope(item: CheckPointSourceObject) -> str | None:
    return item.domain_uid or item.domain or "global"


_SOURCE_ONLY_NAMES = frozenset({
    "any",
    "original",
    "policy targets",
    "policy https targets",
    "internet",
})
_SOURCE_ONLY_UIDS = frozenset({
    "6c488338-8eec-4103-ad21-cd461ac2c476",  # Policy Targets
    "213f0a22-49da-4719-94b3-f2d74623f3fb",  # Policy HTTPS Targets
    "f99b1488-7510-11e2-8668-87656188709b",  # Internet
    "97aeb36a-9aea-11d5-bd16-0090272ccb30",  # Any
})
_EXTERNAL_IDENTITY_TYPES = frozenset({
    "ad-user",
    "ad-group",
    "ad-machine",
    "ldap-group",
    "external-user",
    "external-group",
})
_BUILTIN_SHARED_SCOPES = frozenset({
    "a0bbbc99-adef-4ef8-bb6d-defdefdefdef",  # Check Point Data
    "a0eebc99-afed-4ef8-bb6d-fedfedfedfed",  # System Data
    "a0bbbc99-adef-4ef8-bb6d-cebcebcebceb",  # IPS Data
    "8bf4ac51-2df7-40e1-9bce-bedbedbedbed",  # APPI Data
    "31ab94da-4ab1-5da9-a03d-ddddddaaaaaa",  # LOG Data
})


def _key(value: Any) -> str | None:
    if isinstance(value, dict): return value.get("uid") or value.get("name")
    if isinstance(value, CheckPointObjectReference): return value.uid or value.name
    value = getattr(value, "uid", None) or getattr(value, "name", None) or value
    return str(value) if value not in (None, "") else None


_FIELDS = {
    "hosts": CPReferenceKind.HOST, "networks": CPReferenceKind.NETWORK, "address_ranges": CPReferenceKind.ADDRESS_RANGE,
    "dns_domains": CPReferenceKind.ADDRESS, "wildcard_addresses": CPReferenceKind.ADDRESS, "dynamic_addresses": CPReferenceKind.ADDRESS,
    "updatable_objects": CPReferenceKind.ADDRESS, "groups": CPReferenceKind.GROUP, "groups_with_exclusion": CPReferenceKind.GROUP_WITH_EXCLUSION,
    "services": CPReferenceKind.SERVICE, "service_groups": CPReferenceKind.SERVICE_GROUP,
    "applications": CPReferenceKind.APPLICATION_SITE, "times": CPReferenceKind.TIME,
    "time_groups": CPReferenceKind.TIME_GROUP, "security_zones": CPReferenceKind.SECURITY_ZONE, "users": CPReferenceKind.USER,
    "user_groups": CPReferenceKind.USER_GROUP, "access_roles": CPReferenceKind.ACCESS_ROLE, "permission_profiles": CPReferenceKind.PERMISSION_PROFILE,
    "administrators": CPReferenceKind.ADMINISTRATOR, "gateways": CPReferenceKind.GATEWAY, "clusters": CPReferenceKind.CLUSTER,
    "interoperable_devices": CPReferenceKind.INTEROPERABLE_DEVICE, "vpn_communities": CPReferenceKind.VPN_COMMUNITY,
    "vpn_domains": CPReferenceKind.VPN_DOMAIN, "policy_packages": CPReferenceKind.POLICY_PACKAGE, "access_layers": CPReferenceKind.ACCESS_LAYER,
    "access_sections": CPReferenceKind.ACCESS_SECTION, "access_rules": CPReferenceKind.ACCESS_RULE, "threat_profiles": CPReferenceKind.THREAT_PROFILE,
    "threat_layers": CPReferenceKind.THREAT_LAYER, "threat_rules": CPReferenceKind.THREAT_RULE, "https_inspection_rules": CPReferenceKind.HTTPS_INSPECTION_RULE,
}


@dataclass(slots=True)
class CPReferenceIndex:
    objects: dict[CPReferenceKind, tuple[CheckPointSourceObject, ...]] = dataclass_field(default_factory=dict)
    by_uid: dict[str, CheckPointSourceObject] = dataclass_field(default_factory=dict)
    by_scoped_uid: dict[tuple[str | None, str], tuple[CheckPointSourceObject, ...]] = dataclass_field(default_factory=dict)
    by_name: dict[tuple[str | None, str], tuple[CheckPointSourceObject, ...]] = dataclass_field(default_factory=dict)
    _scopes_by_uid: dict[str, tuple[str | None, ...]] = dataclass_field(default_factory=dict)
    _scopes_by_name: dict[str, tuple[str | None, ...]] = dataclass_field(default_factory=dict)
    kinds_by_object: dict[int, CPReferenceKind] = dataclass_field(default_factory=dict)
    duplicates: list[CPDuplicateObject] = dataclass_field(default_factory=list)
    memberships: tuple[CPMembership, ...] = ()

    def kind_of(self, target: Any) -> CPReferenceKind | None: return self.kinds_by_object.get(id(target))

    def resolve(self, value: Any, *, owner: Any | None = None, expected_kinds: Iterable[CPReferenceKind] = (), source_field: str | None = None):
        key = _key(value); expected = tuple(expected_kinds); scope = _scope(owner) if isinstance(owner, CheckPointSourceObject) else None
        ref_name = (
            value.get("name") if isinstance(value, dict)
            else value.name if isinstance(value, CheckPointObjectReference)
            else getattr(value, "name", None)
        )
        ref_type = (
            value.get("type") if isinstance(value, dict)
            else value.object_type if isinstance(value, CheckPointObjectReference)
            else getattr(value, "object_type", None) or getattr(value, "type", None)
        )
        if (
            not key
            or key.casefold() in _SOURCE_ONLY_NAMES
            or key.casefold() in _SOURCE_ONLY_UIDS
            or (isinstance(ref_name, str) and ref_name.casefold() in _SOURCE_ONLY_NAMES)
        ):
            return CPResolvedReference(ref_name or key or "", None, None, scope, "source_only", source_field)

        def resolve_candidates(candidates: tuple[CheckPointSourceObject, ...] | list[CheckPointSourceObject]):
            typed = [item for item in candidates if not expected or self.kind_of(item) in expected]
            if len(typed) == 1:
                target = typed[0]
                # Inventory-only native application candidates must not become
                # verified cross-domain references through the shared fallback.
                if ((getattr(target, "backup_visibility", None) or target.raw_extra.get("backup-visibility"))
                        == "cross-domain-candidate-only" and scope != _scope(target)):
                    return CPBrokenReference(owner, source_field or "", key, expected, "cross_scope", scope)
                return CPResolvedReference(key, target, self.kind_of(target), scope, "resolved", source_field)
            if candidates and not typed:
                return CPBrokenReference(owner, source_field or "", key, expected, "wrong_type", scope)
            if len(typed) > 1:
                return CPBrokenReference(owner, source_field or "", key, expected, "ambiguous", scope)
            return None

        if scope is not None:
            reference_domain = (
                value.get("domain") if isinstance(value, dict) else getattr(value, "domain", None)
            )
            if isinstance(reference_domain, dict):
                reference_domain = reference_domain.get("uid")
            if reference_domain and reference_domain != scope:
                # An explicitly supplied domain permits an exact UID lookup
                # there. A name or an unqualified cross-domain match does not.
                result = resolve_candidates(self.by_scoped_uid.get((reference_domain, key), ()))
                if result is not None:
                    return result
                return CPBrokenReference(owner, source_field or "", key, expected, "cross_scope", scope)
            uid_result = resolve_candidates(self.by_scoped_uid.get((scope, key), ()))
            if uid_result is not None:
                return uid_result
            name_result = resolve_candidates(self.by_name.get((scope, key), ()))
            if name_result is not None:
                return name_result
            if isinstance(ref_type, str) and ref_type.casefold() in _EXTERNAL_IDENTITY_TYPES:
                return CPResolvedReference(ref_name or key, None, None, scope, "external_identity", source_field)
            for shared_scope in _BUILTIN_SHARED_SCOPES:
                if shared_scope != scope:
                    shared_result = resolve_candidates(self.by_scoped_uid.get((shared_scope, key), ()))
                    if isinstance(shared_result, CPResolvedReference):
                        return shared_result
            if self._scopes_by_uid or self._scopes_by_name:
                exists_other_scope = any(candidate_scope != scope for candidate_scope in self._scopes_by_uid.get(key, ()))
                exists_other_scope = exists_other_scope or any(candidate_scope != scope for candidate_scope in self._scopes_by_name.get(key, ()))
            else:
                exists_other_scope = any(uid == key and candidate_scope != scope for candidate_scope, uid in self.by_scoped_uid)
                exists_other_scope = exists_other_scope or any(name == key and candidate_scope != scope for candidate_scope, name in self.by_name)
            return CPBrokenReference(owner, source_field or "", key, expected, "cross_scope" if exists_other_scope else "missing", scope)

        exact = self.by_uid.get(key)
        if exact is not None:
            if expected and self.kind_of(exact) not in expected:
                return CPBrokenReference(owner, source_field or "", key, expected, "wrong_type", scope)
            return resolve_candidates((exact,))
        uid_candidates = [item for (candidate_scope, uid), items in self.by_scoped_uid.items() if uid == key for item in items]
        if uid_candidates:
            result = resolve_candidates(uid_candidates)
            if result is not None:
                return result
        global_name_candidates = [item for (candidate_scope, name), items in self.by_name.items() if name == key for item in items]
        result = resolve_candidates(global_name_candidates)
        if result is not None:
            return result
        if isinstance(ref_type, str) and ref_type.casefold() in _EXTERNAL_IDENTITY_TYPES:
            return CPResolvedReference(ref_name or key, None, None, scope, "external_identity", source_field)
        return CPBrokenReference(owner, source_field or "", key, expected, "missing", scope)


def _records(config: CheckPointConfig):
    for field_name, kind in _FIELDS.items():
        for item in getattr(config, field_name, ()):
            if isinstance(item, CheckPointSourceObject): yield kind, item


def build_reference_index(config: CheckPointConfig) -> CPReferenceIndex:
    index = CPReferenceIndex()
    by_name: dict[tuple[str | None, str], list[CheckPointSourceObject]] = {}
    by_uid: dict[str, list[CheckPointSourceObject]] = {}
    by_scoped_uid: dict[tuple[str | None, str], list[CheckPointSourceObject]] = {}
    by_kind = {}
    for kind, item in _records(config):
        by_kind.setdefault(kind, []).append(item); index.kinds_by_object[id(item)] = kind
        scope = _scope(item)
        if item.uid:
            by_uid.setdefault(item.uid, []).append(item)
            by_scoped_uid.setdefault((scope, item.uid), []).append(item)
        if item.name:
            by_name.setdefault((scope, item.name), []).append(item)
    index.objects = {kind: tuple(items) for kind, items in by_kind.items()}
    index.by_uid = {uid: items[0] for uid, items in by_uid.items() if len(items) == 1}
    index.by_scoped_uid = {key: tuple(items) for key, items in by_scoped_uid.items()}
    index.by_name = {key: tuple(items) for key, items in by_name.items()}
    scopes_by_uid: dict[str, list[str | None]] = {}
    for candidate_scope, uid in by_scoped_uid:
        scopes_by_uid.setdefault(uid, []).append(candidate_scope)
    scopes_by_name: dict[str, list[str | None]] = {}
    for candidate_scope, name in by_name:
        scopes_by_name.setdefault(name, []).append(candidate_scope)
    index._scopes_by_uid = {uid: tuple(scopes) for uid, scopes in scopes_by_uid.items()}
    index._scopes_by_name = {name: tuple(scopes) for name, scopes in scopes_by_name.items()}
    index.duplicates = [
        CPDuplicateObject(uid, index.kind_of(items[0]), scope, tuple(items))
        for (scope, uid), items in by_scoped_uid.items() if len(items) > 1
    ]
    index.duplicates += [
        CPDuplicateObject(name, index.kind_of(items[0]), scope, tuple(items))
        for (scope, name), items in by_name.items() if len(items) > 1
    ]
    return index


def _membership(owner, field: str, values, index: CPReferenceIndex, kinds) -> tuple[CPMembership, ...]:
    result = []
    for value in values or ():
        if value in (None, ""): continue
        resolution = index.resolve(value, owner=owner, expected_kinds=kinds, source_field=field)
        if isinstance(resolution, CPResolvedReference): result.append(CPMembership(owner, field, resolution.reference, resolution.target, resolution.kind, resolution.scope, resolution.status))
        else: result.append(CPMembership(owner, field, resolution.reference, None, None, resolution.scope, resolution.status, resolution))
    return tuple(result)


def build_memberships(config: CheckPointConfig, index: CPReferenceIndex) -> tuple[CPMembership, ...]:
    result = []
    specs = [
        *((item, "members", item.members, (CPReferenceKind.HOST, CPReferenceKind.NETWORK, CPReferenceKind.ADDRESS_RANGE, CPReferenceKind.ADDRESS, CPReferenceKind.GROUP)) for item in config.groups),
        *((item, "include", (item.include,), (CPReferenceKind.HOST, CPReferenceKind.NETWORK, CPReferenceKind.ADDRESS_RANGE, CPReferenceKind.ADDRESS, CPReferenceKind.GROUP)) for item in config.groups_with_exclusion),
        *((item, "except_", (item.except_,), (CPReferenceKind.HOST, CPReferenceKind.NETWORK, CPReferenceKind.ADDRESS_RANGE, CPReferenceKind.ADDRESS, CPReferenceKind.GROUP)) for item in config.groups_with_exclusion),
        *((item, "members", item.members, (CPReferenceKind.SERVICE, CPReferenceKind.SERVICE_GROUP)) for item in config.service_groups),
        *((item, "members", item.members, (CPReferenceKind.TIME, CPReferenceKind.TIME_GROUP)) for item in config.time_groups),
        *((item, "members", item.members, (CPReferenceKind.USER, CPReferenceKind.USER_GROUP)) for item in config.user_groups),
        *((item, "users", item.users, (CPReferenceKind.USER,)) for item in config.user_groups),
        *((item, "members", item.members, (CPReferenceKind.GATEWAY, CPReferenceKind.CLUSTER, CPReferenceKind.INTEROPERABLE_DEVICE)) for item in config.vpn_domains),
    ]
    for owner, field, values, kinds in specs: result.extend(_membership(owner, field, values, index, kinds))
    return tuple(result)


def iter_rule_references(config: CheckPointConfig, index: CPReferenceIndex):
    """Yield the same scoped rule-reference resolutions used by validation."""
    rule_fields = {
        "source": (CPReferenceKind.HOST, CPReferenceKind.NETWORK, CPReferenceKind.ADDRESS_RANGE, CPReferenceKind.ADDRESS, CPReferenceKind.GROUP, CPReferenceKind.GROUP_WITH_EXCLUSION, CPReferenceKind.SECURITY_ZONE, CPReferenceKind.ACCESS_ROLE, CPReferenceKind.GATEWAY, CPReferenceKind.CLUSTER, CPReferenceKind.INTEROPERABLE_DEVICE),
        "destination": (CPReferenceKind.HOST, CPReferenceKind.NETWORK, CPReferenceKind.ADDRESS_RANGE, CPReferenceKind.ADDRESS, CPReferenceKind.GROUP, CPReferenceKind.GROUP_WITH_EXCLUSION, CPReferenceKind.SECURITY_ZONE, CPReferenceKind.ACCESS_ROLE, CPReferenceKind.GATEWAY, CPReferenceKind.CLUSTER, CPReferenceKind.INTEROPERABLE_DEVICE),
        "service": (CPReferenceKind.SERVICE, CPReferenceKind.SERVICE_GROUP, CPReferenceKind.APPLICATION_SITE), "services_and_applications": (CPReferenceKind.SERVICE, CPReferenceKind.SERVICE_GROUP, CPReferenceKind.APPLICATION_SITE),
        "vpn": (CPReferenceKind.VPN_COMMUNITY,),
        "install_on": (CPReferenceKind.GATEWAY, CPReferenceKind.CLUSTER, CPReferenceKind.INTEROPERABLE_DEVICE), "time": (CPReferenceKind.TIME, CPReferenceKind.TIME_GROUP),
        "original_source": (CPReferenceKind.HOST, CPReferenceKind.NETWORK, CPReferenceKind.ADDRESS_RANGE, CPReferenceKind.ADDRESS, CPReferenceKind.GROUP, CPReferenceKind.GROUP_WITH_EXCLUSION),
        "original_destination": (CPReferenceKind.HOST, CPReferenceKind.NETWORK, CPReferenceKind.ADDRESS_RANGE, CPReferenceKind.ADDRESS, CPReferenceKind.GROUP, CPReferenceKind.GROUP_WITH_EXCLUSION),
        "original_service": (CPReferenceKind.SERVICE, CPReferenceKind.SERVICE_GROUP), "translated_source": (CPReferenceKind.HOST, CPReferenceKind.NETWORK, CPReferenceKind.ADDRESS_RANGE, CPReferenceKind.ADDRESS, CPReferenceKind.GROUP, CPReferenceKind.GROUP_WITH_EXCLUSION),
        "translated_destination": (CPReferenceKind.HOST, CPReferenceKind.NETWORK, CPReferenceKind.ADDRESS_RANGE, CPReferenceKind.ADDRESS, CPReferenceKind.GROUP, CPReferenceKind.GROUP_WITH_EXCLUSION), "translated_service": (CPReferenceKind.SERVICE, CPReferenceKind.SERVICE_GROUP),
    }
    for owner in (*config.access_rules, *config.nat_rules, *config.threat_rules, *config.https_inspection_rules):
        for field, expected in rule_fields.items():
            for value in getattr(owner, field, ()) or ():
                item = index.resolve(value, owner=owner, expected_kinds=expected, source_field=field)
                yield owner, field, item


def collect_broken_references(config: CheckPointConfig, index: CPReferenceIndex | None = None) -> tuple[CPBrokenReference, ...]:
    index = index or build_reference_index(config)
    broken = [item for _, _, item in iter_rule_references(config, index) if isinstance(item, CPBrokenReference)]
    specs = [
        *((item, "access_layers", item.access_layers, (CPReferenceKind.ACCESS_LAYER,)) for item in config.policy_packages),
        *((item, "permission_profiles", item.permission_profiles, (CPReferenceKind.PERMISSION_PROFILE,)) for item in config.administrators),
        *((item, "groups", item.groups, (CPReferenceKind.USER_GROUP,)) for item in config.users),
        *((item, "networks", item.networks, (CPReferenceKind.ADDRESS, CPReferenceKind.HOST, CPReferenceKind.NETWORK, CPReferenceKind.ADDRESS_RANGE)) for item in config.access_roles),
        *((item, "users", item.users, (CPReferenceKind.USER,)) for item in config.access_roles),
        *((item, "groups", item.groups, (CPReferenceKind.USER_GROUP,)) for item in config.access_roles),
    ]
    for owner, field, values, kinds in specs:
        for value in values or ():
            item = index.resolve(value, owner=owner, expected_kinds=kinds, source_field=field)
            if isinstance(item, CPBrokenReference): broken.append(item)
    broken.extend(edge.issue for edge in build_memberships(config, index) if edge.issue)
    return tuple(broken)


__all__ = ["CPBrokenReference", "CPDuplicateObject", "CPMembership", "CPReferenceIndex", "CPReferenceKind", "CPRelationshipIssue", "CPResolvedReference", "build_memberships", "build_reference_index", "collect_broken_references"]
