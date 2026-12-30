"""Scope visibility resolution across shared, device, VSYS, and device-group scopes."""

from __future__ import annotations

from fwmigrate.vendors.palo_alto.model.common.scope import PANSourceScope, pan_scope_identity
from .assignments import assigned_device_group_identity
from .hierarchy import PANDeviceGroupHierarchy


def visible_scopes(
    scope: PANSourceScope | None,
    hierarchy: PANDeviceGroupHierarchy,
) -> tuple[str, ...]:
    """Return ordered scope identities visible from the given source scope."""
    if scope is None:
        return ("shared:shared",)
    if scope.kind == "device-group":
        identity = pan_scope_identity(scope)
        return (identity, *hierarchy.ancestors_of(identity), "shared:shared")
    if scope.kind == "vsys":
        identity = pan_scope_identity(scope)
        device_group = assigned_device_group_identity(scope, hierarchy)
        if device_group:
            visible = (
                identity,
                device_group,
                *hierarchy.ancestors_of(device_group),
                "shared:shared",
            )
            return tuple(dict.fromkeys(visible))
        return (identity, "shared:shared")
    if scope.kind == "device":
        return (pan_scope_identity(scope), "shared:shared")
    return (pan_scope_identity(scope),)


__all__ = ["visible_scopes"]
