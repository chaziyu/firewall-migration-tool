"""On-demand, bounded static address overlap analysis."""

from typing import Any, Iterable

from .duplicates import static_interval


def _relation(a_start: int, a_end: int, b_start: int, b_end: int) -> str:
    if a_start == b_start and a_end == b_end:
        return "equal"
    if a_start <= b_start and a_end >= b_end:
        return "contains"
    if b_start <= a_start and b_end >= a_end:
        return "contained_by"
    return "partial_overlap"


def find_address_overlaps(
    objects: Iterable[dict[str, Any]], *, offset: int = 0, limit: int = 200,
) -> dict[str, Any]:
    """Return a bounded page of overlapping static address pairs within each scope."""
    limit = max(1, min(int(limit), 5000))
    offset = max(0, int(offset))
    entries = []
    for row in objects:
        interval = static_interval(row)
        if interval is not None:
            family, start, end = interval
            entries.append((row.get("scope_id", row.get("vdom")), family, start, end, row))
    entries.sort(key=lambda item: (str(item[0]), item[1], item[2], item[3], str(item[4].get("object_id", ""))))

    skipped = 0
    results: list[dict[str, Any]] = []
    active: list[tuple[Any, int, int, dict[str, Any]]] = []
    active_scope = None
    active_family = None
    has_more = False
    for scope, family, start, end, row in entries:
        if scope != active_scope or family != active_family:
            active = []
            active_scope, active_family = scope, family
        active = [entry for entry in active if entry[2] >= start]
        for other_scope, other_start, other_end, other in active:
            if other.get("object_id") == row.get("object_id"):
                continue
            if skipped < offset:
                skipped += 1
                continue
            if len(results) >= limit:
                has_more = True
                return {"results": results, "offset": offset, "limit": limit, "has_more": has_more}
            results.append({
                "scope_id": scope,
                "family": family,
                "relation": _relation(other_start, other_end, start, end),
                "left_object_id": other.get("object_id"),
                "left_name": other.get("name"),
                "right_object_id": row.get("object_id"),
                "right_name": row.get("name"),
            })
        active.append((scope, start, end, row))
    return {"results": results, "offset": offset, "limit": limit, "has_more": has_more}
