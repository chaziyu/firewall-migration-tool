"""Dependency order and blockers for FortiOS planned items."""
from graphlib import CycleError, TopologicalSorter

from .planning.source_findings import NON_BLOCKING_SCOPES, TRAFFIC_FAMILIES


def build_plan_dependency_index(plan):
    return {item.key: item.dependencies for item in plan.items}


def ordered_items(plan):
    by_key = {item.key: item for item in plan.items}
    if any(parent not in by_key for item in plan.items for parent in item.dependencies):
        raise ValueError("Migration dependency is missing")
    try:
        return tuple(by_key[key] for key in TopologicalSorter(build_plan_dependency_index(plan)).static_order())
    except CycleError as exc:
        raise ValueError("Migration dependency cycle") from exc


def applicable_blocking_findings(plan, item):
    messages = list(plan.findings)
    for finding in getattr(plan, "scoped_findings", ()):
        if finding.scope in NON_BLOCKING_SCOPES:
            continue
        if (finding.scope == "GLOBAL_FATAL"
                or (finding.scope == "ITEM" and item.key in finding.affected_item_keys)
                or (finding.scope == "FAMILY" and item.family in finding.affected_families)
                or (finding.scope == "TRAFFIC_REGION" and item.family in (finding.affected_families or TRAFFIC_FAMILIES))):
            messages.append(finding.message)
    return tuple(dict.fromkeys(messages))


def render_blockers(plan, approved=None):
    blockers = {}
    try:
        ordered = ordered_items(plan)
    except ValueError:
        global_msgs = tuple(f.message for f in getattr(plan, "scoped_findings", ()) if f.scope == "GLOBAL_FATAL")
        return {item.key: tuple(dict.fromkeys((*item.reasons, *plan.findings, *global_msgs, "Invalid migration dependency graph.")))
                for item in plan.items}
    for item in ordered:
        reasons = list(item.reasons) + list(applicable_blocking_findings(plan, item))
        if item.disposition == "BLOCK" and not reasons:
            reasons.append("Unsupported configuration cannot satisfy dependencies.")
        if approved is not None and item.key not in approved:
            reasons.append("Not selected for engineer approval.")
        for parent in item.dependencies:
            if blockers[parent]:
                reasons.append("Blocked dependency: " + parent)
        blockers[item.key] = tuple(dict.fromkeys(reasons))
    return blockers
