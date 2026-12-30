"""Source collection status and part contracts."""

from typing import List, Optional
from pydantic import BaseModel, Field

class CiscoFTDCollectionPart(BaseModel):
    name: str
    status: str
    complete: bool
    count: Optional[int] = None
    failure_reason: Optional[str] = None

class CiscoFTDCollectionMetadata(BaseModel):
    status: str = "UNKNOWN"
    provided: bool = False
    parts: List[CiscoFTDCollectionPart] = Field(default_factory=list)
