"""Reference and semantic dependency graph ordering and closure."""

from __future__ import annotations

from dataclasses import replace

from ..models import PlannedItem, PlanningStatus, ValidationStatus


def topological_order_items(items: tuple[PlannedItem, ...]) -> tuple[PlannedItem, ...]:
    """Deterministically sort items so upstream dependencies appear before dependents."""
    by_id = {item.item_id: item for item in items}
    in_degree: dict[str, int] = {item.item_id: 0 for item in items}
    dependents: dict[str, list[str]] = {item.item_id: [] for item in items}

    for item in items:
        for dep in item.dependencies:
            if dep in by_id and dep != item.item_id:
                in_degree[item.item_id] += 1
                dependents[dep].append(item.item_id)

    # Preserve input order deterministically among zero-in-degree nodes
    original_index = {item.item_id: idx for idx, item in enumerate(items)}
    ready = sorted((item_id for item_id, deg in in_degree.items() if deg == 0), key=lambda iid: original_index[iid])
    ordered: list[PlannedItem] = []

    while ready:
        current = ready.pop(0)
        ordered.append(by_id[current])
        for nxt in dependents[current]:
            in_degree[nxt] -= 1
            if in_degree[nxt] == 0:
                ready.append(nxt)
                ready.sort(key=lambda iid: original_index[iid])

    if len(ordered) != len(items):
        raise ValueError("Cyclic reference dependency detected in planned items")
    return tuple(ordered)


def propagate_dependency_blocks(items: tuple[PlannedItem, ...]) -> tuple[PlannedItem, ...]:
    """Propagate reference and semantic blocks monotonically until fixed point."""
    by_id = {item.item_id: item for item in items}
    hard_blocked_states = {
        ValidationStatus.BLOCKED,
        ValidationStatus.CONFLICT,
        ValidationStatus.DEPENDENCY_BLOCKED,
        ValidationStatus.SEMANTIC_BLOCKED,
    }

    def _is_unhealthy(item: PlannedItem) -> bool:
        return (
            item.planning_status is not PlanningStatus.SUPPORTED
            or item.validation_status in hard_blocked_states
        )

    changed = True
    iterations = 0
    max_iterations = len(items) + 4
    while changed and iterations < max_iterations:
        changed = False
        iterations += 1
        for item_id, item in list(by_id.items()):
            # Missing reference dependency check
            missing_refs = [dep for dep in item.dependencies if dep not in by_id]
            if missing_refs and item.validation_status is not ValidationStatus.DEPENDENCY_BLOCKED:
                by_id[item_id] = replace(
                    item,
                    validation_status=ValidationStatus.DEPENDENCY_BLOCKED,
                    decision_codes=tuple(dict.fromkeys((*item.decision_codes, "DEPENDENCY_BLOCKED"))),
                    reasons=tuple(dict.fromkeys((*item.reasons, f"Missing dependency item(s): {', '.join(missing_refs)}"))),
                )
                changed = True
                continue

            # Reference dependency block propagation
            blocked_ref_deps = [dep for dep in item.dependencies if _is_unhealthy(by_id[dep])]
            if blocked_ref_deps and item.validation_status not in hard_blocked_states:
                by_id[item_id] = replace(
                    item,
                    validation_status=ValidationStatus.DEPENDENCY_BLOCKED,
                    decision_codes=tuple(dict.fromkeys((*item.decision_codes, "DEPENDENCY_BLOCKED"))),
                    reasons=tuple(
                        dict.fromkeys(
                            (*item.reasons, f"Upstream reference dependency blocked: {', '.join(blocked_ref_deps)}")
                        )
                    ),
                )
                changed = True
                continue

            # Semantic dependency block propagation
            blocked_sem_deps = [
                dep for dep in item.semantic_dependencies if dep in by_id and _is_unhealthy(by_id[dep])
            ]
            if blocked_sem_deps and item.validation_status not in hard_blocked_states:
                by_id[item_id] = replace(
                    item,
                    validation_status=ValidationStatus.SEMANTIC_BLOCKED,
                    decision_codes=tuple(dict.fromkeys((*item.decision_codes, "SEMANTIC_BLOCKED"))),
                    reasons=tuple(
                        dict.fromkeys(
                            (*item.reasons, f"Upstream semantic dependency blocked: {', '.join(blocked_sem_deps)}")
                        )
                    ),
                )
                changed = True

    return tuple(by_id[item.item_id] for item in items)
