"""Deterministic topological ordering and dependency checks for Check Point to FortiGate."""

from collections import defaultdict
import heapq


_FAMILY_RANK = {
    "interface": 0,
    "zone": 1,
    "static_route": 2,
    "address": 3,
    "address_group": 4,
    "service": 5,
    "service_group": 6,
    "ip_pool": 7,
    "vip": 8,
    "nat": 9,
    "policy": 10,
    "inactive_policy": 11,
    "inactive_nat": 12,
}


def ordered_items(plan):
    by_key = {item.key: item for item in plan.items}
    indegree = {key: 0 for key in by_key}
    dependents = defaultdict(list)
    for item in plan.items:
        for dep in item.dependencies:
            if dep not in by_key:
                raise ValueError("Check Point to FortiGate plan contains an unresolved dependency")
            indegree[item.key] += 1
            dependents[dep].append(item.key)

    sort_rank = {
        item.key: (_FAMILY_RANK.get(item.family, 99), item.source_order, item.key)
        for item in plan.items
    }
    ready = [(sort_rank[item.key], item.key) for item in plan.items if indegree[item.key] == 0]
    heapq.heapify(ready)
    result = []
    while ready:
        _, key = heapq.heappop(ready)
        result.append(by_key[key])
        for dependent in dependents[key]:
            indegree[dependent] -= 1
            if indegree[dependent] == 0:
                heapq.heappush(ready, (sort_rank[dependent], dependent))
    if len(result) != len(plan.items):
        raise ValueError("Check Point to FortiGate plan contains a dependency cycle")
    return tuple(result)


def validate_plan(plan):
    keys = [item.key for item in plan.items]
    if len(keys) != len(set(keys)):
        raise ValueError("Check Point to FortiGate plan contains duplicate item keys")
    ordered_items(plan)
    for item in plan.items:
        if item.target_disposition not in {None, "CREATE", "CONFIGURE", "REUSE", "BLOCK"}:
            raise ValueError("Invalid target disposition")
    return plan


def ordered_layer_keys(plan):
    branches = {item.key for item in plan.items if item.source_kind == "CPOrderedLayerBranch"}
    if branches:
        branches.update(item.key for item in plan.items if item.source_kind == "CPAccessLayerCleanup")
    return branches


def require_atomic_layer_selection(plan, selected):
    group = ordered_layer_keys(plan)
    if selected is not None and group & selected and not group <= selected:
        raise ValueError("Ordered Check Point policy layers require complete atomic approval")


def dispositions(plan):
    validate_plan(plan)
    result = {}
    owners = defaultdict(list)
    for item in plan.items:
        if item.family in {"address", "address_group", "service", "service_group", "zone", "interface", "ip_pool", "vip"}:
            owners[(item.section, item.target_vdom, item.target_name.casefold())].append(item.key)
    ambiguous = {key for keys in owners.values() if len(keys) > 1 for key in keys}
    for item in ordered_items(plan):
        blocked_dep = any(result[dep] == "BLOCK" for dep in item.dependencies)
        result[item.key] = (
            "BLOCK"
            if item.blockers or blocked_dep or item.key in ambiguous or item.target_disposition == "BLOCK"
            else item.target_disposition or "CREATE"
        )
    group = ordered_layer_keys(plan)
    if group and any(result[key] != "CREATE" for key in group):
        # No partial rulebase, and no reuse of an individual generated branch.
        for key in group:
            result[key] = "BLOCK"
        for item in ordered_items(plan):
            if any(result[dep] == "BLOCK" for dep in item.dependencies):
                result[item.key] = "BLOCK"
    return result
