"""Panorama device-group hierarchy construction and cycle detection."""

from __future__ import annotations

from dataclasses import dataclass, field
from types import MappingProxyType
from collections.abc import Mapping

from fwmigrate.vendors.palo_alto.model.common.scope import PANSourceScope, pan_scope_identity


@dataclass(frozen=True, slots=True)
class PANDeviceGroupHierarchy:
    parents: Mapping[str, str | None]
    ancestors: Mapping[str, tuple[str, ...]]
    descendants: Mapping[str, tuple[str, ...]]
    issues: tuple[str, ...] = ()
    device_groups_by_owner_name: Mapping[tuple[str | None, str], str] = field(default_factory=dict)
    device_groups_by_name: Mapping[str, tuple[str, ...]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        # Accept mapping inputs as the canonical shape while preserving older
        # tuple construction at internal call sites during migration.
        for name in ("parents", "ancestors", "descendants", "device_groups_by_owner_name", "device_groups_by_name"):
            value = getattr(self, name)
            if not hasattr(value, "get"):
                value = dict(value)
            object.__setattr__(self, name, MappingProxyType(dict(value)))

    def parent_of(self, scope_identity: str) -> str | None:
        return self.parents.get(scope_identity)

    def ancestors_of(self, scope_identity: str) -> tuple[str, ...]:
        return self.ancestors.get(scope_identity, ())

    def descendants_of(self, scope_identity: str) -> tuple[str, ...]:
        return self.descendants.get(scope_identity, ())


def _device_owner(scope: PANSourceScope) -> str | None:
    return scope.device_serial or scope.device_name


def build_scope_hierarchy(scopes: list[PANSourceScope]) -> PANDeviceGroupHierarchy:
    """Build an immutable device-group hierarchy from explicit source scopes."""
    device_groups = [scope for scope in scopes if scope.kind == "device-group"]
    by_owner_name = {(_device_owner(scope), scope.name): scope for scope in device_groups}
    parents: dict[str, str | None] = {}
    conflicting: set[str] = set()
    issues: list[str] = []

    for scope in device_groups:
        identity = pan_scope_identity(scope)
        parent_identity = None
        if scope.parent_device_group:
            parent_scope = by_owner_name.get((_device_owner(scope), scope.parent_device_group))
            if parent_scope is None:
                issues.append(
                    f"missing parent device-group {scope.parent_device_group} for {identity}"
                )
            else:
                parent_identity = pan_scope_identity(parent_scope)
        if identity in parents and parents[identity] != parent_identity:
            issues.append(f"conflicting parent declarations for device-group {identity}")
            conflicting.add(identity)
        parents[identity] = parent_identity

    ancestors: dict[str, tuple[str, ...]] = {}
    for identity in parents:
        chain: list[str] = []
        current = parents[identity]
        seen = {identity}
        complete = identity not in conflicting
        while current:
            if current in seen:
                issues.append(f"device-group hierarchy cycle at {current}")
                complete = False
                break
            chain.append(current)
            seen.add(current)
            if current in conflicting:
                complete = False
                break
            if current not in parents:
                issues.append(f"missing parent device-group {current} for {identity}")
                complete = False
                break
            current = parents[current]
        ancestors[identity] = tuple(chain) if complete else ()

    descendants: dict[str, list[str]] = {identity: [] for identity in parents}
    for child, chain in ancestors.items():
        for parent in chain:
            if parent in descendants:
                descendants[parent].append(child)

    return PANDeviceGroupHierarchy(
        parents,
        ancestors,
        {key: tuple(value) for key, value in descendants.items()},
        tuple(dict.fromkeys(issues)),
        {
            (_device_owner(scope), scope.name): pan_scope_identity(scope)
            for scope in device_groups
        },
        {
            name: tuple(pan_scope_identity(scope) for scope in device_groups if scope.name == name)
            for name in {scope.name for scope in device_groups}
        },
    )


__all__ = ["PANDeviceGroupHierarchy", "build_scope_hierarchy"]
