"""Scope hierarchy, assignment, inheritance, and visibility helpers for PAN-OS."""

from __future__ import annotations

from .assignments import assigned_device_group_identity, assigned_template_stack_identities, scope_device_identity
from .hierarchy import PANDeviceGroupHierarchy, build_scope_hierarchy
from .inheritance import device_group_chain, is_inheritable_scope
from .visibility import visible_scopes

__all__ = [
    "PANDeviceGroupHierarchy",
    "assigned_device_group_identity",
    "assigned_template_stack_identities",
    "build_scope_hierarchy",
    "device_group_chain",
    "is_inheritable_scope",
    "scope_device_identity",
    "visible_scopes",
]
