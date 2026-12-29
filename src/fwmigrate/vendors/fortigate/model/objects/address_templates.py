from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel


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
