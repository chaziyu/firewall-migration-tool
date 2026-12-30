"""Explicit Panorama ownership and assignment metadata."""
from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

from ..common.scope import PANSourceScope


class PANPanoramaVsys(BaseModel):
    name: str | None = None
    source_order: int | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)


class PANPanoramaDevice(BaseModel):
    name: str | None = None
    source_order: int | None = None
    vsys: list[PANPanoramaVsys] | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)


class PANPanoramaScope(BaseModel):
    kind: Literal["device_group", "template", "template_stack"]
    name: str | None = None
    source_path: str
    source_order: int | None = None
    scope: PANSourceScope | None = None
    parent_device_group: str | None = None
    devices: list[PANPanoramaDevice] | None = None
    templates: list[str] | None = None
    reference_templates: list[str] | None = None
    description: str | None = None
    software_version: str | None = None
    authorization_code_configured: bool | None = None
    settings: Any = None
    user_group_source: Any = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)
