from __future__ import annotations

from pydantic import BaseModel, Field

from .rule import PANNATRule


class PANNATConfig(BaseModel):
    """Aggregate of extracted PAN-OS NAT domain source models."""

    rules: list[PANNATRule] = Field(default_factory=list)
