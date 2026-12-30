from __future__ import annotations

from pydantic import BaseModel, Field

from .controller import FGWirelessVAP, FGWirelessWTP
from .profiles import FGWirelessWIDSProfile, FGWirelessWTPProfile


class FGWirelessConfig(BaseModel):
    """Own the wireless source collections."""

    wireless_vaps: list[FGWirelessVAP] = Field(default_factory=list)
    wireless_wtps: list[FGWirelessWTP] = Field(default_factory=list)
    wtp_profiles: list[FGWirelessWTPProfile] = Field(default_factory=list)
    wids_profiles: list[FGWirelessWIDSProfile] = Field(default_factory=list)
