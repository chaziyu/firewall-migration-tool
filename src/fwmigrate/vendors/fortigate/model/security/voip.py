from __future__ import annotations

from typing import Any

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGSIPSettings(FGScopedSourceModel):
    values: dict[str, Any] = Field(default_factory=dict)


class FGVoIPProfile(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    comment: str | None = None
    feature_set: str | None = None
    sip_status: str | None = None
    sip_rtp: str | None = None
    sip_strict_register: str | None = None
    sip_invite_rate: int | None = None
    sip_register_rate: int | None = None
    sip_log_violations: str | None = None
    sip: FGSIPSettings | None = None
