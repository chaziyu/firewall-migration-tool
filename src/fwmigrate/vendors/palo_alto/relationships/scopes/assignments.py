"""Explicit device ownership and Panorama assignment resolution."""

from __future__ import annotations

from fwmigrate.vendors.palo_alto.model.common.scope import PANSourceScope
from .hierarchy import PANDeviceGroupHierarchy


def scope_device_identity(scope: PANSourceScope | None) -> str | None:
    """Return the explicit device serial/name or template provenance device owner."""
    if scope is None:
        return None
    provenance = scope.template_provenance or {}
    return (
        scope.device_serial
        or scope.device_name
        or provenance.get("managed_device_serial")
        or provenance.get("managed_device")
    )


def assigned_device_group_identity(
    scope: PANSourceScope,
    hierarchy: PANDeviceGroupHierarchy,
) -> str | None:
    """Resolve an explicitly recorded VSYS-to-device-group assignment.

    The source walker records the Panorama device-group name on managed VSYS
    scopes. Use that explicit association only when it maps unambiguously to
    a device-group present in the extracted source.
    """
    if not scope.device_group:
        return None

    owner = scope.device_serial or scope.device_name
    if owner is not None:
        candidate = hierarchy.device_groups_by_owner_name.get((owner, scope.device_group))
        if candidate is not None:
            return candidate

    candidates = hierarchy.device_groups_by_name.get(scope.device_group, ())
    return candidates[0] if len(candidates) == 1 else None


__all__ = ["assigned_device_group_identity", "scope_device_identity"]
