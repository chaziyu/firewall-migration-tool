"""Configured FortiGate identity relationship evidence."""

from __future__ import annotations

from dataclasses import dataclass

from ..model.config import FortiGateConfig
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
) -> tuple[FSSOGroupEvidence, ...]:
    """Build the existing FSSO-to-user-group-to-policy evidence projection."""
    result = []
    for group in config.identity.fsso_groups:
        vdom = owned_vdom(group)
        if vdom is None:
            continue
        linked_groups = tuple(
            user_group for user_group in config.identity.user_groups
            if owned_vdom(user_group) == vdom and group.name in (user_group.members or ())
        )
        policies = tuple(sorted({
            policy.policy_id for policy in config.firewall.firewall_policies
            if owned_vdom(policy) == vdom
            and any(user_group.name in (policy.groups or ()) for user_group in linked_groups)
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
