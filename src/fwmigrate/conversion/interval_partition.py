"""Bounded integer-box algebra for exact first-match comparison.

No vendor model, firewall defaults, packet evaluation order, or NAT semantics
are inferred here. Callers must establish the full finite comparison domain,
explicit labels/defaults, and representability of all match constraints.
"""
from dataclasses import dataclass

Interval = tuple[int, int]
Box = tuple[Interval, ...]


@dataclass(frozen=True, slots=True)
class Comparison:
    status: str
    witness: tuple[int, ...] | None = None
    left_label: str | None = None
    right_label: str | None = None
    reason: str | None = None


class _BudgetExceeded(Exception):
    pass


def _valid(box: Box, dimensions: int) -> bool:
    return len(box) == dimensions and all(
        type(lo) is int and type(hi) is int and lo <= hi for lo, hi in box
    )


def intersection(left: Box, right: Box) -> Box | None:
    if len(left) != len(right):
        raise ValueError("Interval dimensions differ")
    bounds = tuple((max(a, c), min(b, d)) for (a, b), (c, d) in zip(left, right))
    return bounds if all(lo <= hi for lo, hi in bounds) else None


def subtract(left: Box, right: Box) -> tuple[Box, ...]:
    """Disjoint exact decomposition of left minus right, at most 2n pieces."""
    shared = intersection(left, right)
    if shared is None:
        return (left,)
    core = list(left)
    result = []
    for axis, (lo, hi) in enumerate(shared):
        start, end = core[axis]
        if start < lo:
            result.append(tuple((*core[:axis], (start, lo - 1), *core[axis + 1:])))
        if hi < end:
            result.append(tuple((*core[:axis], (hi + 1, end), *core[axis + 1:])))
        core[axis] = (lo, hi)
    return tuple(result)


def compare_ordered(
    domain: Box,
    left: tuple[tuple[Box, str], ...],
    right: tuple[tuple[Box, str], ...],
    *,
    left_default: str,
    right_default: str,
    complete: bool,
    max_regions: int = 4096,
    max_operations: int = 100_000,
) -> Comparison:
    """Compare complete first-match labeled sets; return witness or unknown.

    Each ordered entry is an explicitly resolved box and outcome label.
    Caller-owned labels must distinguish every outcome relevant to its proof.
    A bounded proof is not a device-level packet-flow verification.
    """
    if complete is not True:
        return Comparison("unknown", reason="INCOMPLETE_MATCH_EVIDENCE")
    dimensions = len(domain)
    if (not 1 <= dimensions <= 8 or not _valid(domain, dimensions)
            or type(max_regions) is not int or not 1 <= max_regions <= 65536
            or type(max_operations) is not int or not 1 <= max_operations <= 1_000_000
            or not isinstance(left_default, str) or not isinstance(right_default, str)):
        raise ValueError("Invalid comparison domain, defaults or limits")
    if len(left) + len(right) > max_operations:
        return Comparison("unknown", reason="PARTITION_BUDGET_EXCEEDED")
    for rules in (left, right):
        if any(not _valid(box, dimensions) or not isinstance(label, str) for box, label in rules):
            raise ValueError("Invalid resolved interval rule")
    operations = 0

    def spend():
        nonlocal operations
        operations += 1
        if operations > max_operations:
            raise _BudgetExceeded

    def partition(region, rules, default):
        pending, emitted = [region], 0
        for box, label in rules:
            remaining = []
            for current in pending:
                spend()
                overlap = intersection(current, box)
                if overlap is None:
                    remaining.append(current)
                else:
                    emitted += 1
                    yield overlap, label
                    remaining.extend(subtract(current, overlap))
                if emitted + len(remaining) > max_regions:
                    raise _BudgetExceeded
            pending = remaining
            if not pending:
                break
        for current in pending:
            yield current, default

    try:
        for region, expected in partition(domain, left, left_default):
            for actual_region, actual in partition(region, right, right_default):
                spend()
                if expected != actual:
                    return Comparison("different", tuple(lo for lo, _ in actual_region), expected, actual)
    except _BudgetExceeded:
        return Comparison("unknown", reason="PARTITION_BUDGET_EXCEEDED")
    return Comparison("equivalent")
