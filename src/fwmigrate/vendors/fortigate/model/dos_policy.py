from typing import Any

from pydantic import BaseModel, Field


class FGDoSAnomaly(BaseModel):
    name: str
    status: str | None = None
    threshold: int | None = None
    action: str | None = None
    log: str | None = None
    log_packet: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)


class FGDoSPolicy(BaseModel):
    policy_id: int | None = None
    vdom: str | None = "root"
    status: str | None = None
    interface: list[str] = Field(default_factory=list)
    srcaddr: list[str] = Field(default_factory=list)
    dstaddr: list[str] = Field(default_factory=list)
    service: list[str] = Field(default_factory=list)
    anomalies: list[FGDoSAnomaly] = Field(default_factory=list)
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)


class FGIPSDoSProfile(BaseModel):
    name: str
    vdom: str | None = "root"
    comments: str | None = None
    anomalies: list[FGDoSAnomaly] = Field(default_factory=list)
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)
