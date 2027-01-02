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

    if scope.device_serial and scope.vsys:
        owner = scope.device_name
        membership = hierarchy.device_group_memberships.get(
            (owner, scope.device_serial, scope.vsys), ()
        )
        if membership:
            return membership[0] if len(membership) == 1 else None

    # Panorama context identifies the configuration owner; the managed device
    # serial is a separate identity and must not be used to search Panorama DGs
    # unless a fixture explicitly models the DG under that owner.
    owners = tuple(dict.fromkeys((scope.device_name, scope.device_serial)))
    for owner in owners:
        if owner is None and scope.device_name is None and scope.device_serial is None:
            continue
        candidate = hierarchy.device_groups_by_owner_name.get((owner, scope.device_group))
        if candidate is not None:
            return candidate

    # A matching name outside this Panorama owner is not assignment evidence.
    return None


def assigned_template_stack_identities(
    scope: PANSourceScope,
    hierarchy: PANDeviceGroupHierarchy,
) -> tuple[str, ...]:
    """Return Template Stack assignments proven by typed Panorama membership."""
    device = scope.device_serial or scope.device_name
    if device is None:
        return ()
    return hierarchy.template_stacks_by_device.get((scope.device_name, device), ())


__all__ = ["assigned_device_group_identity", "assigned_template_stack_identities", "scope_device_identity"]
