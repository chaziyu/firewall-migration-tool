"""Panorama device-group inheritance chain helpers."""

from __future__ import annotations

from fwmigrate.vendors.palo_alto.model.common.scope import PANSourceScope
from .hierarchy import PANDeviceGroupHierarchy


def device_group_chain(
    device_group_identity: str,
    hierarchy: PANDeviceGroupHierarchy,
) -> tuple[str, ...]:
    """Return the device-group inheritance chain from highest ancestor down to target."""
    ancestors = hierarchy.ancestors_of(device_group_identity)
    return (*reversed(ancestors), device_group_identity)


def is_inheritable_scope(scope: PANSourceScope | None) -> bool:
    """Return True if objects in this scope can be inherited by descendant scopes."""
    if scope is None:
        return True
    return scope.kind in {"shared", "device-group"}


__all__ = ["device_group_chain", "is_inheritable_scope"]
