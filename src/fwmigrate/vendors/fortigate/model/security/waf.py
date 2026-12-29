from __future__ import annotations

from typing import Any

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGWAFChild(FGScopedSourceModel):
    source_path: str
    values: dict[str, Any] = Field(default_factory=dict)


class FGWAFProfile(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    comment: str | None = None
    extended_log: str | None = None
    external: str | None = None
    replacemsg_group: str | None = None
    children: list[FGWAFChild] = Field(default_factory=list)
