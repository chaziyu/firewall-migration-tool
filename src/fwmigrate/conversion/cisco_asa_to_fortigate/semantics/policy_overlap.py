"""Ordered ACL safety & policy overlap checks (fail-closed DENY propagation)."""

from __future__ import annotations

from dataclasses import dataclass

from ..models import PlannedItem, PlanningStatus, ValidationStatus
from .address_space import TriState
from .traffic_match import TrafficMatch


@dataclass(frozen=True, slots=True)
class PolicyMatchRecord:
    item_id: str
    acl_name: str
    rule_order: int
    action: str  # "accept" | "deny"
    inactive: bool
    match: TrafficMatch


def compute_acl_semantic_dependencies(
    records: list[PolicyMatchRecord],
    items_by_id: dict[str, PlannedItem],
) -> dict[str, list[str]]:
    """For each active rule, add semantic_dependency on any earlier blocked/unsupported DENY that overlaps or is unknown."""
    extra_sem_deps: dict[str, list[str]] = {}
    by_acl: dict[str, list[PolicyMatchRecord]] = {}
    for rec in records:
        by_acl.setdefault(rec.acl_name, []).append(rec)

    for acl_name, acl_recs in by_acl.items():
        ordered = sorted(acl_recs, key=lambda r: r.rule_order)
        for idx, later in enumerate(ordered):
            if later.inactive or later.action != "accept":
                continue
            for earlier in ordered[:idx]:
                if earlier.inactive or earlier.action != "deny":
                    continue
                e_item = items_by_id.get(earlier.item_id)
                if e_item is None:
                    continue
                is_unhealthy = (
                    e_item.planning_status is not PlanningStatus.SUPPORTED
                    or e_item.validation_status in {
                        ValidationStatus.BLOCKED,
                        ValidationStatus.CONFLICT,
                        ValidationStatus.DEPENDENCY_BLOCKED,
                        ValidationStatus.SEMANTIC_BLOCKED,
                    }
                )
                if not is_unhealthy:
                    continue
                overlap = earlier.match.overlaps(later.match)
                if overlap in {TriState.TRUE, TriState.UNKNOWN}:
                    extra_sem_deps.setdefault(later.item_id, []).append(earlier.item_id)

    return extra_sem_deps
