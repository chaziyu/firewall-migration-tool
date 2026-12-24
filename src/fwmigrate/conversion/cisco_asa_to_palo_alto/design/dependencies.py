"""Dependency ordering and fixed-point block propagation for PAN-OS 11.1."""

from __future__ import annotations

from dataclasses import replace

from ..models import PlannedItem, PlanningStatus, ValidationStatus


def topological_order_items(items: tuple[PlannedItem, ...]) -> tuple[PlannedItem, ...]:
    by_id = {item.item_id: item for item in items}
    in_degree = {item.item_id: 0 for item in items}
    dependents: dict[str, list[str]] = {item.item_id: [] for item in items}
    for item in items:
        for dep in item.dependencies:
            if dep in by_id and dep != item.item_id:
                in_degree[item.item_id] += 1
                dependents[dep].append(item.item_id)
    idx_map = {item.item_id: idx for idx, item in enumerate(items)}
    ready = sorted((iid for iid, deg in in_degree.items() if deg == 0), key=lambda iid: idx_map[iid])
    ordered: list[PlannedItem] = []
    while ready:
        cur = ready.pop(0)
        ordered.append(by_id[cur])
        for nxt in dependents[cur]:
            in_degree[nxt] -= 1
            if in_degree[nxt] == 0:
                ready.append(nxt)
                ready.sort(key=lambda iid: idx_map[iid])
    if len(ordered) != len(items):
        raise ValueError("Cyclic dependency detected in PAN-OS planned items")
    return tuple(ordered)


def propagate_dependency_blocks(items: tuple[PlannedItem, ...]) -> tuple[PlannedItem, ...]:
    by_id = {item.item_id: item for item in items}
    hard_blocked = {
        ValidationStatus.BLOCKED,
        ValidationStatus.CONFLICT,
        ValidationStatus.DEPENDENCY_BLOCKED,
        ValidationStatus.SEMANTIC_BLOCKED,
    }

    def _unhealthy(it: PlannedItem) -> bool:
        return it.planning_status is not PlanningStatus.SUPPORTED or it.validation_status in hard_blocked

    changed = True
    iters = 0
    while changed and iters < len(items) + 4:
        changed = False
        iters += 1
        for iid, it in list(by_id.items()):
            missing = [d for d in it.dependencies if d not in by_id]
            if missing and it.validation_status is not ValidationStatus.DEPENDENCY_BLOCKED:
                by_id[iid] = replace(
                    it,
                    validation_status=ValidationStatus.DEPENDENCY_BLOCKED,
                    decision_codes=tuple(dict.fromkeys((*it.decision_codes, "DEPENDENCY_BLOCKED"))),
                    reasons=tuple(dict.fromkeys((*it.reasons, f"Missing dependency: {', '.join(missing)}"))),
                )
                changed = True
                continue
            bad_refs = [d for d in it.dependencies if _unhealthy(by_id[d])]
            if bad_refs and it.validation_status not in hard_blocked:
                by_id[iid] = replace(
                    it,
                    validation_status=ValidationStatus.DEPENDENCY_BLOCKED,
                    decision_codes=tuple(dict.fromkeys((*it.decision_codes, "DEPENDENCY_BLOCKED"))),
                    reasons=tuple(dict.fromkeys((*it.reasons, f"Upstream dependency blocked: {', '.join(bad_refs)}"))),
                )
                changed = True
                continue
            bad_sem = [d for d in it.semantic_dependencies if d in by_id and _unhealthy(by_id[d])]
            if bad_sem and it.validation_status not in hard_blocked:
                by_id[iid] = replace(
                    it,
                    validation_status=ValidationStatus.SEMANTIC_BLOCKED,
                    decision_codes=tuple(dict.fromkeys((*it.decision_codes, "SEMANTIC_BLOCKED"))),
                    reasons=tuple(dict.fromkeys((*it.reasons, f"Semantic blocker propagated from: {', '.join(bad_sem)}"))),
                )
                changed = True
    return tuple(by_id[it.item_id] for it in items)
