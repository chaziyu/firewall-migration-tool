"""Scope filtering, topological ordering, and mapping fingerprint helpers.

Concise, direct helpers with zero generic computation-graph framework.
"""

from __future__ import annotations

from collections import deque
from typing import Any, Iterable, Mapping

from .artifact import canonical_digest
from .contracts import ConversionCapability, VALID_SCOPES


def validate_scope(scope: str) -> str:
    if not isinstance(scope, str) or scope not in VALID_SCOPES:
        allowed = ", ".join(sorted(VALID_SCOPES))
        raise ValueError(f"Unsupported conversion scope '{scope}'; expected one of: {allowed}")
    return scope


def order_capabilities(capabilities: Iterable[ConversionCapability]) -> tuple[ConversionCapability, ...]:
    """Sort capabilities in dependency order (upstream before downstream)."""
    caps = list(capabilities)
    by_family = {c.family: c for c in caps}
    indegree: dict[str, int] = {c.family: 0 for c in caps}
    dependents: dict[str, list[str]] = {c.family: [] for c in caps}
    for cap in caps:
        for dep in cap.dependencies:
            if dep in by_family:
                indegree[cap.family] += 1
                dependents[dep].append(cap.family)
    queue = deque(c.family for c in caps if indegree[c.family] == 0)
    ordered: list[ConversionCapability] = []
    while queue:
        fam = queue.popleft()
        ordered.append(by_family[fam])
        for child in dependents[fam]:
            indegree[child] -= 1
            if indegree[child] == 0:
                queue.append(child)
    if len(ordered) != len(caps):
        missing = [c.family for c in caps if c not in ordered]
        raise ValueError(f"Circular capability dependencies detected: {', '.join(missing)}")
    return tuple(ordered)


def key_matches_capability(key: str, cap: ConversionCapability) -> bool:
    """Return True if a mapping key explicitly affects this capability."""
    if key in cap.required_mappings or key in cap.global_mapping_keys:
        return True
    if cap.mapping_key_matcher is not None:
        return bool(cap.mapping_key_matcher(key))
    fam = cap.family.casefold()
    k = key.casefold().replace("-", "_")
    return k == fam or k.startswith(f"{fam}:") or k.startswith(f"{fam}.")


def relevant_mappings_for_capability(
    cap: ConversionCapability,
    mappings: Mapping[str, Any],
) -> dict[str, Any]:
    """Extract only mapping entries that affect this capability."""
    return {
        k: v
        for k, v in mappings.items()
        if key_matches_capability(k, cap)
    }


def fingerprint(value: Any) -> str:
    """Deterministic SHA-256 fingerprint for L2/L3 cache keys."""
    return canonical_digest(value)


__all__ = [
    "fingerprint",
    "key_matches_capability",
    "order_capabilities",
    "relevant_mappings_for_capability",
    "validate_scope",
]
