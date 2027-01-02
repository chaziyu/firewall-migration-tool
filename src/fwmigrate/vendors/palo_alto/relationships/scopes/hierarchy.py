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
    incomplete_scopes: frozenset[str] = frozenset()
    device_group_memberships: Mapping[tuple[str | None, str, str], tuple[str, ...]] = field(default_factory=dict)
    template_stacks_by_device: Mapping[tuple[str | None, str], tuple[str, ...]] = field(default_factory=dict)
    templates_by_stack: Mapping[str, tuple[str, ...]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        # Accept mapping inputs as the canonical shape while preserving older
        # tuple construction at internal call sites during migration.
        for name in (
            "parents", "ancestors", "descendants", "device_groups_by_owner_name",
            "device_groups_by_name", "device_group_memberships", "template_stacks_by_device",
            "templates_by_stack",
        ):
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

    def is_complete(self, scope_identity: str) -> bool:
        return scope_identity in self.parents and scope_identity not in self.incomplete_scopes


def _device_owner(scope: PANSourceScope) -> str | None:
    return scope.device_serial or scope.device_name


def build_scope_hierarchy(scopes: list[PANSourceScope], panorama_scopes=()) -> PANDeviceGroupHierarchy:
    """Build an immutable device-group hierarchy from explicit source scopes."""
    device_groups = [scope for scope in scopes if scope.kind == "device-group"]
    by_owner_name = {(_device_owner(scope), scope.name): scope for scope in device_groups}
    parents: dict[str, str | None] = {}
    conflicting: set[str] = set()
    incomplete: set[str] = set()
    issues: list[str] = []

    for scope in device_groups:
        identity = pan_scope_identity(scope)
        parent_identity = None
        if scope.parent_device_group:
            parent_scope = by_owner_name.get((_device_owner(scope), scope.parent_device_group))
            if parent_scope is None:
                incomplete.add(identity)
                issues.append(
                    f"missing parent device-group {scope.parent_device_group} for {identity}"
                )
            else:
                parent_identity = pan_scope_identity(parent_scope)
        if identity in parents and parents[identity] != parent_identity:
            issues.append(f"conflicting parent declarations for device-group {identity}")
            conflicting.add(identity)
            incomplete.add(identity)
        parents[identity] = parent_identity

    ancestors: dict[str, tuple[str, ...]] = {}
    for identity in parents:
        chain: list[str] = []
        current = parents[identity]
        seen = {identity}
        complete = identity not in incomplete
        while current:
            if current in incomplete:
                complete = False
                incomplete.add(identity)
                break
            if current in seen:
                issues.append(f"device-group hierarchy cycle at {current}")
                complete = False
                incomplete.update(seen)
                break
            chain.append(current)
            seen.add(current)
            if current in conflicting:
                complete = False
                incomplete.update(seen)
                break
            if current not in parents:
                issues.append(f"missing parent device-group {current} for {identity}")
                complete = False
                incomplete.update(seen)
                break
            current = parents[current]
        ancestors[identity] = tuple(chain) if complete else ()
        if not complete:
            incomplete.add(identity)

    descendants: dict[str, list[str]] = {identity: [] for identity in parents}
    for child, chain in ancestors.items():
        for parent in chain:
            if parent in descendants:
                descendants[parent].append(child)

    memberships: dict[tuple[str | None, str, str], list[str]] = {}
    stacks_by_device: dict[tuple[str | None, str], list[str]] = {}
    templates_by_stack: dict[str, tuple[str, ...]] = {}
    for panorama_scope in panorama_scopes:
        if panorama_scope.scope is None:
            continue
        owner = _device_owner(panorama_scope.scope)
        identity = pan_scope_identity(panorama_scope.scope)
        if panorama_scope.kind == "device_group":
            for device in panorama_scope.devices or ():
                if not device.name:
                    continue
                for vsys in device.vsys or ():
                    if vsys.name:
                        memberships.setdefault((owner, device.name, vsys.name), []).append(identity)
        elif panorama_scope.kind == "template_stack":
            templates_by_stack[identity] = tuple(panorama_scope.templates or ())
            for device in panorama_scope.devices or ():
                if device.name:
                    stacks_by_device.setdefault((owner, device.name), []).append(identity)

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
        frozenset(incomplete),
        {key: tuple(values) for key, values in memberships.items()},
        {key: tuple(values) for key, values in stacks_by_device.items()},
        templates_by_stack,
    )


__all__ = ["PANDeviceGroupHierarchy", "build_scope_hierarchy"]
