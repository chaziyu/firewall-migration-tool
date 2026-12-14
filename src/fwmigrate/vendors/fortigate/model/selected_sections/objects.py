"""FortiGate selected section models (objects)."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class FGAddress6TemplateValue(BaseModel):
    name: str
    value: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGAddress6TemplateSegment(BaseModel):
    id: int | None = None
    bits: int | None = None
    exclusive: str | None = None
    name: str | None = None
    values: list[FGAddress6TemplateValue] = Field(default_factory=list)
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGAddress6Template(BaseModel):
    name: str
    vdom: str | None = "root"
    fabric_object: str | None = None
    ip6: str | None = None
    subnet_segment_count: int | None = None
    segments: list[FGAddress6TemplateSegment] = Field(default_factory=list)
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGFirewallRegion(BaseModel):
    id: int | None = None
    name: str | None = None
    city: list[int] = Field(default_factory=list)
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGVendorMAC(BaseModel):
    id: int | None = None
    name: str | None = None
    mac_number: int | None = None
    obsolete: int | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)

class FGProxyAddress(BaseModel):
    name: str
    vdom: str | None = "root"
    type: str | None = None
    host_regex: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)
