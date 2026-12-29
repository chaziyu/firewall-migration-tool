from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGAuthPolicy(FGScopedSourceModel):
    policy_id: int | None = None
    vdom: str | None = "root"
    name: str | None = None
    status: str | None = None
    srcintf: list[str] = Field(default_factory=list)
    srcaddr: list[str] = Field(default_factory=list)
    dstaddr: list[str] = Field(default_factory=list)
    srcaddr6: list[str] = Field(default_factory=list)
    dstaddr6: list[str] = Field(default_factory=list)
    service: str | None = None
    groups: list[str] = Field(default_factory=list)
    users: list[str] = Field(default_factory=list)
    active_auth_method: str | None = None
    sso_auth_method: str | None = None
    web_auth_cookie: str | None = None
    http_auth_type: str | None = None
    srcaddr_negate: str | None = None
    dstaddr_negate: str | None = None
    comments: str | None = None


class FGAuthenticationRule(FGScopedSourceModel):
    name: str
    status: str | None = None
    srcintf: list[str] | None = None
    srcaddr: list[str] | None = None
    dstaddr: list[str] | None = None
    protocol: str | None = None
    active_auth_method: str | None = None
    sso_auth_method: str | None = None
    vdom: str | None = "root"


class FGAuthenticationScheme(FGScopedSourceModel):
    name: str
    method: str | None = None
    user_database: list[str] | None = None
    vdom: str | None = "root"
