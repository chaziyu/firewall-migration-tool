"""Native scoped Cisco ASA inventory accounting for Cisco FTD migration."""

from collections import Counter

from ..plan_dependencies import dispositions


def build_coverage(plan, source_inventory=(), derived=None, *, approved_items=None):
    state = dispositions(plan)
    counts = Counter()
    for row in plan.items:
        disp = state[row.key]
        if disp == "BLOCK":
            counts["manual_records"] += 1
        elif approved_items is not None and row.key not in approved_items:
            counts["unapproved_records"] += 1
        else:
            counts["planned_records"] += 1

    return {
        "source_records": len(source_inventory) if source_inventory else len(plan.items),
        "plan_items": len(plan.items),
        **{name: counts[name] for name in ("planned_records", "manual_records", "unapproved_records")},
    }
