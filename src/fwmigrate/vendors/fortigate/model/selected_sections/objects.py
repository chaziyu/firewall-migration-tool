"""FortiGate selected section models (objects)."""

from __future__ import annotations

from typing import Any

from ..base import FGScopedSourceModel
from pydantic import BaseModel, Field


class FGAddress6TemplateValue(FGScopedSourceModel):
    name: str
    value: str | None = None

class FGAddress6TemplateSegment(FGScopedSourceModel):
    id: int | None = None
    bits: int | None = None
    exclusive: str | None = None
    name: str | None = None
    values: list[FGAddress6TemplateValue] = Field(default_factory=list)

class FGAddress6Template(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    fabric_object: str | None = None
    ip6: str | None = None
    subnet_segment_count: int | None = None
    segments: list[FGAddress6TemplateSegment] = Field(default_factory=list)

class FGFirewallRegion(FGScopedSourceModel):
    id: int | None = None
    name: str | None = None
    city: list[int] = Field(default_factory=list)

class FGVendorMAC(FGScopedSourceModel):
    id: int | None = None
    name: str | None = None
    mac_number: int | None = None
    obsolete: int | None = None

class FGProxyAddress(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    type: str | None = None
    host_regex: str | None = None
