from __future__ import annotations

from pydantic import BaseModel, Field

from .stitch import FGAutomationAction, FGAutomationStitch, FGAutomationTrigger


class FGAutomationConfig(BaseModel):
    """Own the automation source collections."""

    automation_triggers: list[FGAutomationTrigger] = Field(default_factory=list)
    automation_actions: list[FGAutomationAction] = Field(default_factory=list)
    automation_stitches: list[FGAutomationStitch] = Field(default_factory=list)
