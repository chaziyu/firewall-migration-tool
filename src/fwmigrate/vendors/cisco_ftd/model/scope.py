"""Typed ownership and archive scope for Cisco FTD source records."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, model_validator

Ownership = Literal["global", "domain", "device", "unknown"]


class CiscoFTDSourceScope(BaseModel):
    """Immutable source ownership and archive context.

    ``source_plane`` is deliberately kept in provenance and identity. A plane
    describes how evidence was collected; it does not establish ownership.
    """

    model_config = ConfigDict(frozen=True)

    ownership: Ownership = "unknown"
    domain_id: str | None = None
    device_id: str | None = None
    archive_id: str | None = None
    revision: str | None = None
    source_context: str | None = None

    @model_validator(mode="after")
    def validate_ownership(self) -> CiscoFTDSourceScope:
        if self.ownership == "domain" and not self.domain_id:
            raise ValueError("domain ownership requires a domain_id")
        if self.ownership == "device" and not self.device_id:
            raise ValueError("device ownership requires a device_id")
        if self.ownership == "global" and (self.domain_id or self.device_id):
            raise ValueError("global ownership cannot carry a domain_id or device_id")
        return self
