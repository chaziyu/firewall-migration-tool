"""Scope filtering and reverse-dependency helpers for incremental conversion.

Intentionally concise: computes active capabilities, inexpensive outside-scope
counts, and affected families for mapping changes without a generic graph IR.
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


def filter_capabilities(
    capabilities: Iterable[ConversionCapability],
    scope: str,
) -> tuple[ConversionCapability, ...]:
    """Select only capabilities that belong to the requested target scope."""
    validated = validate_scope(scope)
    return tuple(cap for cap in capabilities if cap.applies_to_scope(validated))


def build_scope_summary(
    source: Any,
    capabilities: Iterable[ConversionCapability],
    scope: str,
) -> tuple[tuple[ConversionCapability, ...], dict[str, int]]:
    """Return active capabilities and inexpensive aggregated outside-scope counts."""
    validated = validate_scope(scope)
    active: list[ConversionCapability] = []
    outside_counts: dict[str, int] = {}
    for cap in capabilities:
        if cap.applies_to_scope(validated):
            active.append(cap)
        else:
            count = cap.count_source_items(source)
            if count > 0:
                outside_counts[cap.family] = count
    return tuple(active), outside_counts


def build_reverse_dependencies(
    capabilities: Iterable[ConversionCapability],
) -> dict[str, tuple[str, ...]]:
    """Map each family to the families that directly depend on it."""
    rev: dict[str, list[str]] = {}
    for cap in capabilities:
        rev.setdefault(cap.family, [])
    for cap in capabilities:
        for dep in cap.dependencies:
            rev.setdefault(dep, []).append(cap.family)
    return {family: tuple(dict.fromkeys(deps)) for family, deps in rev.items()}


def _expand_dependents(
    capabilities: tuple[ConversionCapability, ...],
    roots: set[str],
) -> frozenset[str]:
    rev = build_reverse_dependencies(capabilities)
    affected = set(roots)
    queue = deque(roots)
    while queue:
        current = queue.popleft()
        for dependent in rev.get(current, ()):
            if dependent not in affected:
                affected.add(dependent)
                queue.append(dependent)
    return frozenset(affected)


def affected_families_for_changes(
    capabilities: tuple[ConversionCapability, ...],
    changed_mapping_keys: Iterable[str],
    *,
    target_settings_changed: bool = False,
    scope_changed: bool = False,
) -> frozenset[str]:
    """Identify the smallest safe set of families impacted by input changes."""
    all_families = frozenset(cap.family for cap in capabilities)
    if target_settings_changed or scope_changed:
        return all_families
    changed_keys = tuple(changed_mapping_keys)
    if not changed_keys:
        return frozenset()

    roots: set[str] = set()
    for key in changed_keys:
        matched = False
        for cap in capabilities:
            if key in cap.global_mapping_keys:
                # Global mapping key invalidates every capability declaring it
                # (and its transitive dependents).
                roots.add(cap.family)
                matched = True
            elif key in cap.required_mappings or _key_matches_family(key, cap.family):
                roots.add(cap.family)
                matched = True
        if not matched:
            # Conservative fail-safe: if a mapping key cannot be scoped,
            # invalidate all active families rather than risking stale output.
            return all_families
    return _expand_dependents(capabilities, roots)


def _key_matches_family(key: str, family: str) -> bool:
    parts = key.casefold().replace("-", "_").split(":")
    if not parts:
        return False
    fam = family.casefold()
    # Common decision key conventions: "vdom:kind:name:field" or "family.name"
    tokens = set(parts) | set(key.casefold().split("."))
    if fam in tokens:
        return True
    singular = fam[:-1] if fam.endswith("s") else fam
    if singular in tokens:
        return True
    if fam == "addresses" and ("address" in tokens or "address6" in tokens or "address_group" in tokens or "address_group6" in tokens):
        return True
    if fam == "services" and ("service" in tokens or "service_group" in tokens or "service_name" in tokens or "service_names" in tokens):
        return True
    if fam == "interfaces" and ("interface" in tokens or "target_interface" in tokens):
        return True
    if fam == "zones" and ("zone" in tokens or "target_zone" in tokens):
        return True
    if fam == "policies" and ("policy" in tokens or "security_rule" in tokens or "policy_settings" in tokens):
        return True
    if fam == "nat" and ("vip" in tokens or "ippool" in tokens or "nat_rule" in tokens):
        return True
    return False


def fingerprint(value: Any) -> str:
    """Deterministic SHA-256 fingerprint for cache keys."""
    return canonical_digest(value)


def family_fingerprints(
    capabilities: Iterable[ConversionCapability],
    *,
    target_settings: Mapping[str, Any],
    mappings: Mapping[str, Any],
) -> dict[str, str]:
    """Compute a stable input fingerprint per capability family."""
    settings_fp = fingerprint(dict(target_settings))
    out: dict[str, str] = {}
    for cap in capabilities:
        relevant: dict[str, Any] = {}
        for key, value in mappings.items():
            if (
                key in cap.required_mappings
                or key in cap.global_mapping_keys
                or _key_matches_family(key, cap.family)
            ):
                relevant[key] = value
        out[cap.family] = fingerprint({
            "family": cap.family,
            "settings": settings_fp,
            "mappings": relevant,
        })
    return out


__all__ = [
    "affected_families_for_changes",
    "build_reverse_dependencies",
    "build_scope_summary",
    "family_fingerprints",
    "filter_capabilities",
    "fingerprint",
    "validate_scope",
]
