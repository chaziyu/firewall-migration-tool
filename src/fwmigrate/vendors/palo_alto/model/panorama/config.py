from __future__ import annotations

from pydantic import BaseModel, Field

from .scope import PANPanoramaScope


class PANPanoramaConfig(BaseModel):
    """Aggregate of extracted PAN-OS Panorama ownership metadata."""

    scopes: list[PANPanoramaScope] = Field(default_factory=list)
