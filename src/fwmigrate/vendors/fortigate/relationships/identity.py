"""Configured FortiGate identity relationship evidence."""

from __future__ import annotations

from dataclasses import dataclass

from ..model.common.scope import source_scope
from ..model.config import FortiGateConfig
from .dependencies import RelationshipContext, build_relationship_context
from .references.models import ReferenceIndex, ReferenceKind, owned_vdom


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
) -> tuple[FSSOGroupEvidence, ...]:
    """Build the existing FSSO-to-user-group-to-policy evidence projection."""
    relationship_context = relationship_context or build_relationship_context(config, references)
    if relationship_context.references is not references:
        raise ValueError("FSSO evidence and relationship context must share the same ReferenceIndex")
    result = []
    for group in config.identity.fsso_groups:
        vdom = owned_vdom(group)
        if vdom is None:
            continue
        linked_groups_list = []
        seen_groups: set[int] = set()
        for occurrence in relationship_context.occurrences_to(
            scope=source_scope("vdom", vdom),
            name=group.name,
            kinds=(ReferenceKind.FSSO_GROUP,),
        ):
            user_group = occurrence.source_object
            if (
                occurrence.source_kind == "user_group"
                and occurrence.source_field == "members"
                and occurrence.reference == group.name
                and user_group is not None
                and owned_vdom(user_group) == vdom
                and id(user_group) not in seen_groups
            ):
                linked_groups_list.append(user_group)
                seen_groups.add(id(user_group))
        linked_groups = tuple(linked_groups_list)
        group_names = {item.name for item in linked_groups}
        policies = tuple(sorted({
            policy.policy_id for policy in config.firewall.firewall_policies
            if owned_vdom(policy) == vdom
            and group_names.intersection(
                occurrence.reference
                for occurrence in relationship_context.occurrences_from(policy, field_name="groups")
            )
            and policy.policy_id is not None
        }))
        server = references.get(
            ReferenceKind.FSSO_SERVER,
            vdom=vdom,
            name=group.server_name or "",
        ) if group.server_name else None
        result.append(FSSOGroupEvidence(
            group.name,
            vdom,
            group.server_name,
            "Resolved" if server else ("Not configured" if not group.server_name else "Missing"),
            tuple(item.name for item in linked_groups),
            policies,
        ))
    return tuple(result)


__all__ = ["FSSOGroupEvidence", "build_fsso_group_evidence"]
