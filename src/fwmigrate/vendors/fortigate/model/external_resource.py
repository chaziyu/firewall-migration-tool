# model/external_resource.py

from __future__ import annotations

from typing import Any

from .base import FGScopedSourceModel
from pydantic import BaseModel, Field


class FGExternalResource(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"

    resource: str | None = None
    type: str | None = None
    comments: str | None = None
    refresh_rate: int | None = None

    explicit_fields: set[str] = Field(default_factory=set)