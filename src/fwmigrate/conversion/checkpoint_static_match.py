"""Bounded Check Point source operand helpers (no target CLI semantics)."""
from collections import Counter
import re


def ambiguous_names(rows):
    counts = Counter(row.name.casefold() for row in rows if row.name)
    return {name for name, count in counts.items() if count > 1}


def normalize_ports(raw):
    """Exact union of comma-separated ports and closed ranges, no operators."""
    if raw is None or isinstance(raw, bool):
        return None
    tokens = str(raw).strip().split(",")
    if not 1 <= len(tokens) <= 64:
        return None
    bounds = []
    for token in tokens:
        match = re.fullmatch(r"\s*(\d{1,5})(?:\s*-\s*(\d{1,5}))?\s*", token)
        if not match:
            return None
        lo, hi = int(match[1]), int(match[2] or match[1])
        if not 1 <= lo <= hi <= 65535:
            return None
        bounds.append((lo, hi))
    merged = []
    for lo, hi in sorted(bounds):
        if merged and lo <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(hi, merged[-1][1]))
        else:
            merged.append((lo, hi))
    return ",".join(str(lo) if lo == hi else f"{lo}-{hi}" for lo, hi in merged)


def resolve_index(index, uid, name):
    """Resolve explicit UID or unambiguous name/bare UID without fallback."""
    if uid:
        return index.by_uid.get(uid)
    if not name or name.casefold() in index.ambiguous_names:
        return None
    by_uid, by_name = index.by_uid.get(name), index.by_name.get(name.casefold())
    if by_uid is not None and by_name is not None and by_uid is not by_name:
        return None
    return by_uid or by_name


def special_any(index, uid, name):
    # A real object named Any must never become a wildcard. Explicit UID
    # references are resolved normally rather than interpreted by name.
    return bool(not uid and name and name.casefold() == "any"
                and "any" not in index.ambiguous_names and resolve_index(index, uid, name) is None)
