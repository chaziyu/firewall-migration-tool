"""Coverage accounting for Check Point to FortiGate migrations."""

from collections import Counter

from ..plan_dependencies import dispositions


def build_coverage(plan, source_inventory=(), *, approved_items=None):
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
        "generated_ordered_layer_branches": sum(row.source_kind == "CPOrderedLayerBranch" for row in plan.items),
        "generated_exclusion_members": sum(row.source_kind == "CPGroupWithExclusionMember" for row in plan.items),
        **{k: counts[k] for k in ("planned_records", "manual_records", "unapproved_records")},
    }
