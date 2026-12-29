from __future__ import annotations

from typing import Literal

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGLocalInPolicy(FGScopedSourceModel):
    policy_id: int | None = None
    vdom: str | None = "root"
    address_family: Literal["ipv4", "ipv6"] = "ipv4"
    uuid: str | None = None
    intf: list[str] = Field(default_factory=list)
    srcaddr: list[str] = Field(default_factory=list)
    dstaddr: list[str] = Field(default_factory=list)
    srcaddr_negate: str | None = None
    dstaddr_negate: str | None = None
    action: str | None = None
    service: list[str] = Field(default_factory=list)
    service_negate: str | None = None
    schedule: str | None = None
    status: str | None = None
    comments: str | None = None
    virtual_patch: str | None = None
