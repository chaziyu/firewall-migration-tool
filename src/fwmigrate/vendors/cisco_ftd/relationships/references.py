"""Cisco FTD source-reference indexing and resolution."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any

from ..model.scope import CiscoFTDSourceScope
from ..model.policies.access_control import CiscoFTDAccessControlRule


class FTDReferenceKind(str, Enum):
    NETWORK_ADDRESS = "NETWORK_ADDRESS"
    NETWORK_GROUP = "NETWORK_GROUP"
    SERVICE_OBJECT = "SERVICE_OBJECT"
    SERVICE_GROUP = "SERVICE_GROUP"
    SECURITY_ZONE = "SECURITY_ZONE"
    INTERFACE = "INTERFACE"
    TIME_RANGE = "TIME_RANGE"
    REALM = "REALM"
    REALM_USER = "REALM_USER"
    REALM_USER_GROUP = "REALM_USER_GROUP"
    LOCAL_REALM_USER = "LOCAL_REALM_USER"
    FMC_USER_ROLE = "FMC_USER_ROLE"
    INTRUSION_POLICY = "INTRUSION_POLICY"
    FILE_POLICY = "FILE_POLICY"
    DECRYPTION_POLICY = "DECRYPTION_POLICY"
    DNS_POLICY = "DNS_POLICY"
    SECURITY_INTELLIGENCE_SOURCE = "SECURITY_INTELLIGENCE_SOURCE"
    VARIABLE_SET = "VARIABLE_SET"
    SLA_MONITOR = "SLA_MONITOR"
    VPN_ENDPOINT = "VPN_ENDPOINT"
    IKE_POLICY = "IKE_POLICY"
    IPSEC_PROPOSAL = "IPSEC_PROPOSAL"
    APPLICATION = "APPLICATION"
    URL_CATEGORY = "URL_CATEGORY"
    URL_OBJECT = "URL_OBJECT"
    VLAN_OBJECT = "VLAN_OBJECT"
    VIRTUAL_ROUTER = "VIRTUAL_ROUTER"
    ADDRESS_POOL = "ADDRESS_POOL"
    CERTIFICATE = "CERTIFICATE"
    CERTIFICATE_MAP = "CERTIFICATE_MAP"
    GROUP_POLICY = "GROUP_POLICY"
    PREFILTER_POLICY = "PREFILTER_POLICY"
    PREFILTER_RULE = "PREFILTER_RULE"
    NETWORK_ANALYSIS_POLICY = "NETWORK_ANALYSIS_POLICY"
    RAVPN_CONNECTION_PROFILE = "RAVPN_CONNECTION_PROFILE"
    INTRUSION_RULE_GROUP = "INTRUSION_RULE_GROUP"
    INTRUSION_RULE_BEHAVIOR = "INTRUSION_RULE_BEHAVIOR"
    ACCESS_CONTROL_POLICY = "ACCESS_CONTROL_POLICY"
    IDENTITY_POLICY = "IDENTITY_POLICY"
    ACCESS_CONTROL_DEFAULT_ACTION = "ACCESS_CONTROL_DEFAULT_ACTION"


@dataclass(frozen=True)
class FTDReferenceIssue:
    owner: str | None
    field: str
    reference: str
    source_plane: str
    source_context: str | None = None
    domain_id: str | None = None
    status: str = "UNRESOLVED"
    reference_id: str | None = None
    reference_name: str | None = None
    expected_kinds: tuple[str, ...] = ()
    found_kinds: tuple[str, ...] = ()
    scope: str | None = None
    reason: str = "unresolved"
    owner_id: str | None = None
    device_id: str | None = None
    source_evidence: dict[str, Any] | None = None


@dataclass(frozen=True, slots=True)
class FTDReferenceScope:
    """Typed namespace used by reference lookup, including source-plane identity."""

    source_plane: str
    source_context: str | None
    domain_id: str | None
    archive_id: str | None = None
    revision: str | None = None
    device_id: str | None = None
    ownership: str = "unknown"

    def revision_wide(self) -> FTDReferenceScope:
        """Return the selected archive revision namespace without domain ownership."""
        return FTDReferenceScope(
            source_plane=self.source_plane,
            source_context=self.source_context,
            domain_id=None,
            archive_id=self.archive_id,
            revision=self.revision,
            device_id=None,
            ownership="unknown",
        )

    def same_archive_namespace(self, other: FTDReferenceScope) -> bool:
        return (
            self.source_plane == other.source_plane
            and self.source_context == other.source_context
            and self.archive_id == other.archive_id
            and self.revision == other.revision
        )

    def same_domain_namespace(self, other: FTDReferenceScope) -> bool:
        return (
            self.source_plane == other.source_plane
            and self.source_context == other.source_context
            and self.domain_id == other.domain_id
            and self.archive_id == other.archive_id
            and self.revision == other.revision
        )


class FTDReferenceResolver:
    """Resolve vendor-native references without mutating CiscoFTDConfig."""

    def __init__(self) -> None:
        self.by_id: dict[tuple[FTDReferenceScope, FTDReferenceKind, str], list[Any]] = {}
        self.by_name: dict[tuple[FTDReferenceScope, FTDReferenceKind, str], list[Any]] = {}
        self.id_scopes = {}
        self.name_scopes = {}
        self._scope_by_record_id: dict[int, tuple[tuple[Any, ...], FTDReferenceScope]] = {}
        self.unavailable = {}
        self.unavailable_details = {}
        self.issues: list[FTDReferenceIssue] = []
        self.resolved: list[dict[str, Any]] = []
        self.identity_relationships: list[dict[str, Any]] = []

    def key_scope(self, record: Any) -> FTDReferenceScope:
        """Build and cache a named lookup scope from the typed record scope."""
        attributes = getattr(record, "source_attributes", None)
        if not isinstance(attributes, dict):
            attributes = {}
        provenance = attributes.get("source_provenance")
        provenance_scope = provenance.get("scope") if isinstance(provenance, dict) else None
        if not isinstance(provenance_scope, dict):
            provenance_scope = {}
        signature = (
            getattr(record, "source_plane", "unknown"),
            getattr(record, "source_context", None),
            getattr(record, "domain_id", None),
            getattr(record, "device_id", None),
            attributes.get("archive_id"),
            attributes.get("revision"),
            attributes.get("domain_id"),
            attributes.get("device_id"),
            provenance_scope.get("source_context"),
            provenance_scope.get("domain_id"),
            provenance_scope.get("device_id"),
            provenance_scope.get("archive_id"),
            provenance_scope.get("revision"),
            provenance_scope.get("ownership"),
        )
        cached = self._scope_by_record_id.get(id(record))
        if cached is not None and cached[0] == signature:
            return cached[1]
        source_scope = getattr(record, "source_scope", None)
        if not isinstance(source_scope, CiscoFTDSourceScope):
            domain_id = getattr(record, "domain_id", None)
            device_id = getattr(record, "device_id", None)
            source_scope = CiscoFTDSourceScope(
                ownership="device" if device_id else "domain" if domain_id else "unknown",
                domain_id=domain_id,
                device_id=device_id,
                source_context=getattr(record, "source_context", None),
            )
        source_plane = getattr(record, "source_plane", "unknown")
        domain_id = source_scope.domain_id
        source_context = source_scope.source_context or getattr(record, "source_context", None)
        if source_plane not in {"fmc-backup", "fmc-backup-lina"} and domain_id:
            source_context = None
        archive_id = source_scope.archive_id if source_context is None else None
        revision = source_scope.revision if source_context is None else None
        scope = FTDReferenceScope(
            source_plane=source_plane,
            source_context=source_context,
            domain_id=domain_id,
            archive_id=archive_id,
            revision=revision,
            device_id=source_scope.device_id,
            ownership=source_scope.ownership,
        )
        self._scope_by_record_id[id(record)] = (signature, scope)
        return scope

    @staticmethod
    def identity(value: Any) -> tuple[str | None, str | None]:
        if isinstance(value, dict):
            return (
                str(value["id"]) if value.get("id") is not None else None,
                str(value["name"]) if value.get("name") is not None else None,
            )
        if hasattr(value, "source_id"):
            return (
                str(value.source_id) if value.source_id else None,
                str(value.name) if value.name else None,
            )
        return (None, str(value)) if value is not None else (None, None)

    def register(self, kind: FTDReferenceKind, records: Any) -> None:
        for item in records:
            domain = self.key_scope(item)
            ids = {str(item.source_id)} if item.source_id else set()
            if item.source_plane == "fmc-backup-lina" and item.source_attributes.get("lina_reference_id"):
                ids.add(item.source_attributes["lina_reference_id"])
            for ident in ids:
                self.by_id.setdefault((domain, kind, ident), []).append(item)
                self.id_scopes.setdefault((kind, ident), set()).add(domain)
            if item.name and item.source_attributes.get("source_name_explicit", True):
                self.by_name.setdefault((domain, kind, item.name), []).append(item)
                self.name_scopes.setdefault((kind, item.name), set()).add(domain)

    def register_unavailable(self, kind, ident, owner, *, evidence=None):
        """Retain evidence of a definition whose format could not be projected."""
        domain = self.key_scope(owner)
        key = (domain, kind, ident)
        self.unavailable[key] = self.unavailable.get(key, 0) + 1
        if evidence:
            self.unavailable_details.setdefault(key, []).append(evidence)
        self.id_scopes.setdefault((kind, ident), set()).add(domain)

    def _lookup(self, owner, value, kinds, scope=None):
        ref_id, ref_name = self.identity(value)
        domain = self.key_scope(owner)
        ident = ref_id or ref_name
        index = self.by_id if ref_id else self.by_name
        candidates = [(kind, item) for kind in kinds for item in index.get((domain, kind, ident), ())]

        device = scope or domain.device_id
        scope_registry = self.id_scopes if ref_id else self.name_scopes
        if device and not candidates:
            # Device-owned records may refer to definitions in their own domain.
            # Explicit sensor scope only admits records for that sensor.
            for kind in kinds:
                for other in scope_registry.get((kind, ident), ()):
                    if not domain.same_domain_namespace(other):
                        continue
                    if other.device_id == device or (
                        scope is None and other.device_id is None
                        and other.ownership in {"domain", "global"}
                    ):
                        candidates.extend((kind, item) for item in index.get((other, kind, ident), ()))

        if (not candidates and ref_id and kinds == (FTDReferenceKind.APPLICATION,)
                and domain.source_plane == "fmc-backup"):
            # Native application catalogs are revision-wide. Only explicitly marked
            # catalog records may cross a domain boundary within this revision.
            catalog_scope = domain.revision_wide()
            candidates = [(FTDReferenceKind.APPLICATION, item)
                          for item in self.by_id.get((catalog_scope, FTDReferenceKind.APPLICATION, ref_id), ())
                          if item.source_attributes.get("catalog_scope") == "REVISION"]
        if (not candidates and ref_id and scope and kinds == (FTDReferenceKind.INTERFACE,)
                and owner.source_plane == "fmc-backup"):
            # A zone's explicit sensor UUID can establish the interface's device scope
            # even when only the interface carries domain ownership.
            for other in self.id_scopes.get((FTDReferenceKind.INTERFACE, ref_id), ()):
                if domain.same_archive_namespace(other):
                    candidates.extend((FTDReferenceKind.INTERFACE, item)
                                      for item in self.by_id.get((other, FTDReferenceKind.INTERFACE, ref_id), ())
                                      if item.device_id == scope)
        if scope:
            candidates = [(kind, item) for kind, item in candidates if item.device_id == scope]
        elif device:
            matching = [(kind, item) for kind, item in candidates if item.device_id == device]
            global_items = [(kind, item) for kind, item in candidates if item.device_id is None]
            candidates = matching or (global_items if not scope else [])
        elif owner.source_plane.startswith("fmc-backup"):
            candidates = [(kind, item) for kind, item in candidates if item.device_id is None]
        missing = sum(self.unavailable.get((domain, kind, ident), 0) for kind in kinds) if ref_id else 0
        return candidates, missing

    def resolve(
        self,
        owner: Any,
        field_name: str,
        value: Any,
        kinds: tuple[FTDReferenceKind, ...],
        *,
        special: frozenset[str] = frozenset(),
        scope: str | None = None,
        relationship_type: str | None = None,
    ) -> None:
        ref_id, ref_name = self.identity(value)
        if ref_id is None and ref_name is None:
            return
        if ref_id is None and ref_name and ref_name.casefold() in special:
            return
        if (owner.source_plane == "fmc-backup" and field_name == "base_policy"
                and ref_id and ref_id == owner.source_id):
            self.issues.append(FTDReferenceIssue(
                owner.name, field_name, ref_id, owner.source_plane, owner.source_context,
                owner.domain_id, "UNVERIFIED", ref_id, ref_name,
                tuple(kind.value for kind in kinds), (), scope, "self-reference",
                owner_id=owner.source_id, device_id=owner.device_id,
                source_evidence=self._evidence(owner, value)))
            return
        if getattr(value, "source_attributes", {}).get("device_scope_unverified"):
            self.issues.append(FTDReferenceIssue(
                owner.name, field_name, ref_id or ref_name or "", owner.source_plane,
                owner.source_context, owner.domain_id, "UNVERIFIED", ref_id, ref_name,
                tuple(kind.value for kind in kinds), (), scope, "unverified-device-scope",
                owner_id=owner.source_id, device_id=owner.device_id, source_evidence=self._evidence(owner, value)))
            return

        domain = self.key_scope(owner)
        source_type = getattr(value, "source_type", None)
        if source_type and source_type.casefold() in {"securityzone", "security-zone"}:
            kinds = tuple(dict.fromkeys((*kinds, FTDReferenceKind.SECURITY_ZONE)))
        elif source_type and source_type.casefold().replace("_", "").replace("-", "") in {
            "localrealmuser", "localuser"
        }:
            kinds = (FTDReferenceKind.LOCAL_REALM_USER,)

        found, unavailable = self._lookup(owner, value, kinds, scope)
        if len(found) == 1 and not unavailable:
            actual_kind, match = found[0]
            self.resolved.append({
                "owner": owner.name,
                "owner_id": owner.source_id,
                "source_plane": owner.source_plane,
                "source_context": owner.source_context,
                "domain_id": owner.domain_id,
                "device_id": scope or owner.device_id,
                "field": field_name,
                "reference_id": ref_id,
                "reference_name": ref_name,
                "kind": actual_kind.value,
                "target_id": match.source_id,
                "target_name": match.name,
                "target_domain_id": match.domain_id,
                "target_device_id": match.device_id,
                "target_source_context": match.source_context,
                "target_name_explicit": match.source_attributes.get("source_name_explicit", True),
                "target_definition_complete": match.source_attributes.get("definition_complete"),
                **({"owner_section": "policies"} if owner.source_plane.startswith("fmc-backup")
                   and isinstance(owner, CiscoFTDAccessControlRule) else {}),
            })
            if relationship_type:
                self.identity_relationships.append({
                    "relationship_type": relationship_type,
                    "owner_id": owner.source_id,
                    "owner_name": owner.name,
                    "target_id": match.source_id,
                    "target_name": match.name,
                    "source_plane": owner.source_plane,
                })
            return

        reason, status = "unresolved", "UNRESOLVED"
        lookup_index = self.by_id if ref_id else self.by_name
        scope_registry = self.id_scopes if ref_id else self.name_scopes
        if len(found) + unavailable > 1:
            reason, status = "ambiguous", "AMBIGUOUS"
        elif unavailable:
            reason, status = "unsupported-definition", "UNSUPPORTED_FORMAT"
        elif scope and any(
            lookup_index.get((candidate_scope, kind, ref_id or ref_name), ())
            for kind in kinds
            for candidate_scope in scope_registry.get((kind, ref_id or ref_name), ())
            if domain.same_domain_namespace(candidate_scope)
        ):
            scoped = [
                item
                for kind in kinds
                for candidate_scope in scope_registry.get((kind, ref_id or ref_name), ())
                if domain.same_domain_namespace(candidate_scope)
                for item in lookup_index.get((candidate_scope, kind, ref_id or ref_name), ())
            ]
            if scoped and all(item.device_id is not None and item.device_id != scope for item in scoped):
                reason, status = "outside-device-scope", "OUT_OF_SCOPE"
            else:
                reason, status = "unverified-device-scope", "UNVERIFIED"
        else:
            if any(scope_registry.get((kind, ref_id or ref_name), set()) - {domain} for kind in kinds):
                reason, status = "out-of-scope", "OUT_OF_SCOPE"
            else:
                other = [
                    item
                    for kind in FTDReferenceKind if kind not in kinds
                    for item in (
                        self.by_id.get((domain, kind, ref_id), ())
                        if ref_id else self.by_name.get((domain, kind, ref_name), ())
                    )
                ]
                if other:
                    reason, status = "wrong-kind", "WRONG_KIND"

        found_kinds = tuple(
            kind.value for kind in FTDReferenceKind
            if bool(self.by_id.get((domain, kind, ref_id), ()))
            or bool(self.by_name.get((domain, kind, ref_name), ()))
        )
        evidence = self._evidence(owner, value)
        if unavailable and ref_id:
            definitions = [entry for kind in kinds
                           for entry in self.unavailable_details.get((domain, kind, ref_id), ())]
            if definitions:
                evidence["unavailable_definitions"] = definitions[:8]
        self.issues.append(FTDReferenceIssue(
            owner.name,
            field_name,
            ref_id or ref_name or "",
            owner.source_plane,
            owner.source_context,
            owner.domain_id,
            status,
            ref_id,
            ref_name,
            tuple(kind.value for kind in kinds),
            found_kinds,
            scope or owner.source_context or owner.source_plane,
            reason,
            owner_id=owner.source_id,
            device_id=scope or owner.device_id,
            source_evidence=evidence,
        ))

    @staticmethod
    def _evidence(owner, value):
        attrs = getattr(owner, "source_attributes", {}) or {}
        ref_attrs = getattr(value, "source_attributes", {}) or {}
        return {key: val for key, val in {
            "table": attrs.get("backup_table"),
            "member": ref_attrs.get("backup_member") or attrs.get("backup_member"),
            "owner_line": attrs.get("source_line_number"),
            "reference_line": ref_attrs.get("source_line_number"),
            "sensor_uuid": ref_attrs.get("device_id"),
            "backup_link_tables": ref_attrs.get("backup_link_tables"),
        }.items() if val is not None}

    def detect_group_cycles(self, groups: Any, group_kind: FTDReferenceKind) -> None:
        """Detect recursive cycles in network or service object groups."""
        visited, active = set(), set()
        for root in groups:
            if id(root) in visited:
                continue
            stack = [(root, iter(root.members or ()))]
            active.add(id(root))
            while stack:
                group, members = stack[-1]
                member = next(members, None)
                if member is None:
                    visited.add(id(group))
                    active.discard(id(group))
                    stack.pop()
                    continue
                matches, unavailable = self._lookup(group, member, (group_kind,))
                if len(matches) != 1 or unavailable:
                    continue
                target = matches[0][1]
                if id(target) in active:
                    mid, mname = self.identity(member)
                    self.issues.append(FTDReferenceIssue(
                        group.name, "members", mid or mname or "", group.source_plane,
                        group.source_context, group.domain_id, "UNVERIFIED", mid, mname,
                        (group_kind.value,), (group_kind.value,),
                        group.source_context or group.source_plane, "group-cycle",
                        owner_id=group.source_id, device_id=group.device_id))
                elif id(target) not in visited:
                    active.add(id(target))
                    stack.append((target, iter(target.members or ())))


__all__ = ["FTDReferenceIssue", "FTDReferenceKind", "FTDReferenceResolver", "FTDReferenceScope"]
