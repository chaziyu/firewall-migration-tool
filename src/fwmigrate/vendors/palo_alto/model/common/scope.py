from __future__ import annotations

from typing import Any, Dict, Optional

from pydantic import BaseModel, Field


class PANSourceScope(BaseModel):
    kind: str
    name: str
    device_name: Optional[str] = None
    # A managed firewall serial is part of VSYS identity. ``device_name`` is
    # retained for compatibility with standalone/device scopes, while this
    # field prevents two different firewalls' ``vsys1`` scopes from colliding.
    device_serial: Optional[str] = None
    vsys: Optional[str] = None
    device_group: Optional[str] = None
    parent_device_group: Optional[str] = None
    template_stack: Optional[str] = None
    template_provenance: Dict[str, Any] = Field(default_factory=dict)


def pan_scope_identity(scope: PANSourceScope) -> str:
    """Return a stable identity for explicit source ownership context."""
    identity = f"{scope.kind}:{scope.name}"
    if scope.kind == "shared":
        return identity

    qualifier = scope.device_serial or scope.device_name
    if qualifier:
        identity += f":device:{qualifier}"
    if scope.vsys and scope.kind in {"template", "template-stack"}:
        identity += f":vsys:{scope.vsys}"
    return identity
