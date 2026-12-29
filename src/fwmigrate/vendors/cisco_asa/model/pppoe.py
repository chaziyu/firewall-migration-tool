from __future__ import annotations

from typing import Optional

from pydantic import Field

from .base import CiscoSourceRecord


class CiscoVPDNGroup(CiscoSourceRecord):
    request_dialout: Optional[str] = None
    authentication: list[str] = Field(default_factory=list)
    localname: Optional[str] = None
    source_order: int = 0
    review_reasons: list[str] = Field(default_factory=list)


class CiscoVPDNUser(CiscoSourceRecord):
    password_present: bool = False
    encrypted: bool = False
    source_order: int = 0
