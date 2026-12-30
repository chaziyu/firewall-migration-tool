"""Native management configuration models."""

from typing import Any, Dict, List
from pydantic import BaseModel, Field

class CiscoFTDManagementSetting(BaseModel):
    name: str
    setting: str
    values: List[str] = Field(default_factory=list)
    typed_values: Dict[str, Any] = Field(default_factory=dict)
    raw_lines: List[str] = Field(default_factory=list)
    source_attributes: Dict[str, Any] = Field(default_factory=dict)
