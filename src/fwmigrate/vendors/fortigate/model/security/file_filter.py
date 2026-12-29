from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGFileFilterRule(FGScopedSourceModel):
    name: str
    comment: str | None = None
    protocol: list[str] = Field(default_factory=list)
    file_type: list[str] = Field(default_factory=list)
    action: str | None = None
    direction: str | None = None
    password_protected: str | None = None


class FGFileFilterProfile(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    comment: str | None = None
    feature_set: str | None = None
    replacemsg_group: str | None = None
    log: str | None = None
    extended_log: str | None = None
    scan_archive_contents: str | None = None
    rules: list[FGFileFilterRule] = Field(default_factory=list)
