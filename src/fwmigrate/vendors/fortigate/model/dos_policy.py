from typing import Any

from .base import FGScopedSourceModel
from pydantic import BaseModel, Field


class FGDoSAnomaly(FGScopedSourceModel):
    name: str
    status: str | None = None
    threshold: int | None = None
    action: str | None = None
    log: str | None = None
    log_packet: str | None = None


class FGDoSPolicy(FGScopedSourceModel):
    policy_id: int | None = None
    vdom: str | None = "root"
    status: str | None = None
    interface: list[str] = Field(default_factory=list)
    srcaddr: list[str] = Field(default_factory=list)
    dstaddr: list[str] = Field(default_factory=list)
    service: list[str] = Field(default_factory=list)
    anomalies: list[FGDoSAnomaly] = Field(default_factory=list)


class FGIPSDoSProfile(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    comments: str | None = None
    anomalies: list[FGDoSAnomaly] = Field(default_factory=list)
