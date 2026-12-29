from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGApplicationListEntry(FGScopedSourceModel):
    id: int | None = None
    category: list[int] = Field(default_factory=list)
    application: list[int] = Field(default_factory=list)
    risk: list[int] = Field(default_factory=list)
    popularity: list[int] = Field(default_factory=list)
    protocols: list[str] = Field(default_factory=list)
    vendor: list[str] = Field(default_factory=list)
    technology: list[str] = Field(default_factory=list)
    behavior: list[str] = Field(default_factory=list)
    action: str | None = None
    log: str | None = None
    log_packet: str | None = None
    per_ip_shaper: str | None = None
    session_ttl: str | None = None
    shaper: str | None = None
    shaper_reverse: str | None = None
    quarantine: str | None = None
    quarantine_expiry: str | None = None
    quarantine_log: str | None = None
    sub_category: str | None = None


class FGApplicationList(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    comment: str | None = None
    options: list[str] = Field(default_factory=list)
    other_application_action: str | None = None
    other_application_log: str | None = None
    unknown_application_action: str | None = None
    unknown_application_log: str | None = None
    enforce_default_app_port: str | None = None
    default_network_services: str | None = None
    deep_app_inspection: str | None = None
    extended_log: str | None = None
    replacemsg_group: str | None = None
    control_default_network_services: str | None = None
    entries: list[FGApplicationListEntry] = Field(default_factory=list)
