"""Configured FortiGate identity relationship evidence."""

from __future__ import annotations

from dataclasses import dataclass

from ..model.common.scope import source_scope
from ..model.config import FortiGateConfig
from .dependencies import RelationshipContext, build_relationship_context
from .references.index import ReferenceIndex
from .references.models import (
    AdministratorRemoteGroupResolution,
    ReferenceKind,
    RemoteGroupMatch,
)
from .references.scope import owned_vdom


def resolve_administrator_remote_groups(
    config: FortiGateConfig,
    index: ReferenceIndex,
) -> dict[tuple[str, str], AdministratorRemoteGroupResolution]:
    """Resolve administrator group selectors only through assigned VDOMs."""
    result: dict[tuple[str, str], AdministratorRemoteGroupResolution] = {}
    for administrator in config.system.administrators:
        scope = administrator.cli_vdom if administrator.cli_vdom is not None else "global"
        key = (scope, administrator.name)
        if not administrator.remote_group:
            result[key] = AdministratorRemoteGroupResolution("not_configured")
            continue

        if administrator.cli_vdom is not None:
            search_vdoms = (administrator.cli_vdom,)
        else:
            assigned = tuple(dict.fromkeys(
                vdom for vdom in administrator.vdoms
                if vdom and vdom.strip().lower() not in {"all", "none"}
            ))
            if not assigned:
                result[key] = AdministratorRemoteGroupResolution("scope_unverified")
                continue
            search_vdoms = assigned

        candidates = [
            (vdom, candidate.target)
            for vdom in search_vdoms
            for candidate in index.candidates(
                ReferenceKind.USER_GROUP,
                scope=source_scope("vdom", vdom),
                name=administrator.remote_group,
            )
        ]
        if not candidates:
            result[key] = AdministratorRemoteGroupResolution("missing")
            continue
        if len(candidates) != 1:
            result[key] = AdministratorRemoteGroupResolution("ambiguous")
            continue

        vdom, group = candidates[0]
        matches = tuple(
            RemoteGroupMatch(
                server_name=match.server_name,
                group_name=match.group_name,
                is_ldap=bool(
                    match.server_name
                    and index.get(ReferenceKind.LDAP_SERVER, vdom=vdom, name=match.server_name)
                ),
            )
            for match in group.matches
        )
        result[key] = AdministratorRemoteGroupResolution(
            "resolved",
            resolved_name=group.name,
            resolved_vdom=vdom,
            matches=matches,
            ldap_matches=tuple(match for match in matches if match.is_ldap),
        )
    return result


@dataclass(frozen=True, slots=True)
class FSSOGroupEvidence:
    name: str
    vdom: str
    server_name: str | None
    server_resolution: str
    user_groups: tuple[str, ...]
    policy_ids: tuple[int, ...]


def build_fsso_group_evidence(
    config: FortiGateConfig,
    references: ReferenceIndex,
    relationship_context: RelationshipContext | None = None,
    *,
    work_counts: dict[str, int] | None = None,
) -> tuple[FSSOGroupEvidence, ...]:
    """Build the existing FSSO-to-user-group-to-policy evidence projection."""
    if not config.identity.fsso_groups:
        if (
            relationship_context is not None
            and relationship_context.references is not references
        ):
            raise ValueError(
                "FSSO evidence and relationship context must share the same ReferenceIndex"
            )
        return ()
    relationship_context = relationship_context or build_relationship_context(
        config, references
    )
    if relationship_context.references is not references:
        raise ValueError(
            "FSSO evidence and relationship context must share the same ReferenceIndex"
        )
    linked_user_groups: dict[tuple[str, str], list[object]] = {}
    seen_user_groups: dict[tuple[str, str], set[int]] = {}
    policy_ids_by_group: dict[tuple[str, str], set[int]] = {}
    firewall_policies = {
        id(policy): policy for policy in config.firewall.firewall_policies
    }
    membership_occurrence_count = 0
    policy_group_occurrence_count = 0
    occurrences = relationship_context.occurrences
    for occurrence in occurrences:
        if (
            occurrence.source_kind == "user_group"
            and occurrence.source_field == "members"
        ):
            user_group = occurrence.source_object
            vdom = owned_vdom(user_group) if user_group is not None else None
            if (
                vdom is not None
                and ReferenceKind.FSSO_GROUP in occurrence.allowed_kinds
                and occurrence.scope == source_scope("vdom", vdom)
            ):
                key = (vdom, occurrence.reference)
                membership_occurrence_count += 1
                seen = seen_user_groups.setdefault(key, set())
                if id(user_group) not in seen:
                    linked_user_groups.setdefault(key, []).append(user_group)
                    seen.add(id(user_group))
        policy = firewall_policies.get(id(occurrence.source_object))
        if policy is not None and occurrence.source_field == "groups":
            vdom = owned_vdom(policy)
            if vdom is not None and policy.policy_id is not None:
                policy_ids_by_group.setdefault((vdom, occurrence.reference), set()).add(
                    policy.policy_id
                )
                policy_group_occurrence_count += 1

    if work_counts is not None:
        work_counts.update(
            {
                "fsso_groups_processed": 0,
                "relationship_occurrences_scanned": len(occurrences),
                "membership_occurrences_indexed": membership_occurrence_count,
                "policy_group_occurrences_indexed": policy_group_occurrence_count,
                "firewall_policy_objects_indexed": len(firewall_policies),
                "firewall_policy_candidates_scanned": 0,
                "policy_group_occurrences_visited": 0,
            }
        )
    result = []
    for group in config.identity.fsso_groups:
        vdom = owned_vdom(group)
        if vdom is None:
            continue
        if work_counts is not None:
            work_counts["fsso_groups_processed"] += 1
        linked_groups = tuple(linked_user_groups.get((vdom, group.name), ()))
        group_names = {item.name for item in linked_groups}
        policy_ids = {
            policy_id
            for group_name in group_names
            for policy_id in policy_ids_by_group.get((vdom, group_name), ())
        }
        policies = tuple(sorted(policy_ids))
        server = (
            references.get(
                ReferenceKind.FSSO_SERVER,
                vdom=vdom,
                name=group.server_name or "",
            )
            if group.server_name
            else None
        )
        result.append(
            FSSOGroupEvidence(
                group.name,
                vdom,
                group.server_name,
                "Resolved"
                if server
                else ("Not configured" if not group.server_name else "Missing"),
                tuple(item.name for item in linked_groups),
                policies,
            )
        )
    return tuple(result)


__all__ = ["FSSOGroupEvidence", "build_fsso_group_evidence"]
