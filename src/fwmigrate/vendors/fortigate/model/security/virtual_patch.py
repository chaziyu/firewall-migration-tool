from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGVirtualPatchProfile(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    comment: str | None = None
    severity: list[str] = Field(default_factory=list)
    action: str | None = None
    log: str | None = None
