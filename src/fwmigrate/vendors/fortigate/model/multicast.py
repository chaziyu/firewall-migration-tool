from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class FGMulticastAddress(BaseModel):
    name: str
    vdom: str | None = "root"
    family: Literal["ipv4", "ipv6"]
    start_ip: str | None = None
    end_ip: str | None = None
    ip6: str | None = None
    visibility: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)


class FGMulticastPolicy(BaseModel):
    policy_id: int | None = None
    vdom: str | None = "root"
    uuid: str | None = None
    srcintf: list[str] | None = None
    dstintf: list[str] | None = None
    srcaddr: list[str] | None = None
    dstaddr: list[str] | None = None
    action: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)
