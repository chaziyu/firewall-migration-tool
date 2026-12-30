"""Policy selector records such as URL categories and time ranges."""

from __future__ import annotations
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field
from ..base import CiscoFTDSourceRecord

class CiscoFTDURLCategory(CiscoFTDSourceRecord): pass

class CiscoFTDVLANObject(CiscoFTDSourceRecord): pass

class CiscoFTDRecurringTimeRangeEntry(BaseModel):
    recurrence_type: Optional[str] = None
    days: Optional[List[str]] = None
    daily_start_time: Optional[str] = None
    daily_end_time: Optional[str] = None
    range_start_day: Optional[str] = None
    range_start_time: Optional[str] = None
    range_end_day: Optional[str] = None
    range_end_time: Optional[str] = None
    explicit_fields: List[str] = Field(default_factory=list)
    raw_extra: Dict[str, Any] = Field(default_factory=dict)

class CiscoFTDTimeRange(CiscoFTDSourceRecord):
    description: Optional[str] = None
    absolute_start_date_time: Optional[str] = None
    absolute_end_date_time: Optional[str] = None
    recurrence_entries: Optional[List[CiscoFTDRecurringTimeRangeEntry]] = None
