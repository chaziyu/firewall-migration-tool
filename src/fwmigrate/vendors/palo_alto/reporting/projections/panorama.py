"""Panorama scope hierarchy report projections."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from fwmigrate.vendors.palo_alto.model.common.scope import pan_scope_identity


def project_panorama_scopes(context) -> Iterable[dict[str, Any]]:
    hierarchy = context.relationships.scope_hierarchy
    for scope in context.config.scopes:
        scope_id = pan_scope_identity(scope)
        yield {
            "scope": scope_id,
            "kind": scope.kind,
            "name": scope.name,
            "parent": hierarchy.parent_of(scope_id) if hierarchy is not None else scope.parent_device_group,
            "device_name": scope.device_name,
            "device_serial": scope.device_serial,
        }


__all__ = ["project_panorama_scopes"]
