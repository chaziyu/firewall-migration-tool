from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGSoftwareSwitch(FGScopedSourceModel):
    """Explicit membership and policy for `config system switch-interface`."""

    name: str
    vdom: str | None = None
    members: list[str] = Field(default_factory=list)
    intra_switch_policy: str | None = None


class FGVirtualSwitchPort(FGScopedSourceModel):
    name: str
    alias: str | None = None


class FGPhysicalSwitch(FGScopedSourceModel):
    name: str
    vdom: str | None = None
    age_enable: str | None = None
    age_val: int | None = None


class FGVirtualSwitch(FGScopedSourceModel):
    name: str
    vdom: str | None = None
    physical_switch: str | None = None
    vlan: int | None = None
    span: str | None = None
    span_dest_port: str | None = None
    span_direction: str | None = None
    span_source_port: str | None = None
    ports: list[FGVirtualSwitchPort] = Field(default_factory=list)
