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


def build_scope_bundle(
    source: Any,
    capabilities: Iterable[ConversionCapability],
    scope: str,
) -> tuple[tuple[ConversionCapability, ...], dict[str, int], dict[str, Any]]:
    """Return ordered active capabilities, outside-scope counts, and selected candidates."""
    validated = validate_scope(scope)
    active: list[ConversionCapability] = []
    outside_counts: dict[str, int] = {}
    candidates: dict[str, Any] = {}
    for cap in capabilities:
        if cap.applies_to_scope(validated):
            active.append(cap)
            candidates[cap.family] = cap.select_candidates(source)
        else:
            count = cap.count_source_items(source)
            if count > 0:
                outside_counts[cap.family] = count
    return order_capabilities(active), outside_counts, candidates


def key_matches_capability(key: str, cap: ConversionCapability) -> bool:
    """Return True if a mapping key can affect this capability."""
    if key in cap.required_mappings or key in cap.global_mapping_keys:
        return True
    if cap.mapping_key_matcher is not None:
        return bool(cap.mapping_key_matcher(key))
    k = key.casefold().replace("-", "_")
    fam = cap.family.casefold()
    tokens = set(k.split(":")) | set(k.split("."))
    if fam in tokens:
        return True
    singular = fam[:-1] if fam.endswith("s") else fam
    if singular in tokens:
        return True
    aliases = {
        "addresses": {"address", "address6", "address_group", "address_group6", "network_objects"},
        "services": {"service", "service_group", "service_name", "service_names", "service_objects"},
        "schedules": {"schedule", "schedule_group"},
        "interfaces": {"interface", "target_interface", "interface_map", "management_profile"},
        "zones": {"zone", "target_zone", "zone_map"},
        "routing": {"route", "static_route", "virtual_router"},
        "nat": {"vip", "ippool", "nat_rule", "snat", "external_zone"},
        "policies": {"policy", "security_rule", "policy_settings", "access_layer"},
        "vpn": {"phase1", "phase2", "ipsec", "ike"},
        "dhcp": {"dhcp_server"},
    }
    return bool(tokens & aliases.get(fam, set()))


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


def source_candidates_fingerprint(cap: ConversionCapability, candidates: Any) -> str:
    """Compute a fast, deterministic fingerprint of selected native candidates."""
    if cap.source_fingerprint_fn is not None:
        return cap.source_fingerprint_fn(candidates)
    if isinstance(candidates, dict):
        return fingerprint(sorted(str(k) for k in candidates.keys()))
    if isinstance(candidates, (list, tuple)):
        keys = [getattr(item, "name", None) or getattr(item, "id", None) or i for i, item in enumerate(candidates)]
        return fingerprint({"count": len(candidates), "keys": keys})
    return fingerprint(type(candidates).__name__)


__all__ = [
    "build_scope_bundle",
    "fingerprint",
    "key_matches_capability",
    "order_capabilities",
    "relevant_mappings_for_capability",
    "source_candidates_fingerprint",
    "validate_scope",
]
