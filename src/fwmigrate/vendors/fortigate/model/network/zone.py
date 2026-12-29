from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGZoneTaggingEntry(FGScopedSourceModel):
    name: str

    category: str | None = None
    tags: list[str] = Field(default_factory=list)


class FGZone(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"

    description: str | None = None

    # Direct FortiGate relationship:
    # system zone.interface → interface names
    members: list[str] = Field(default_factory=list)

    intrazone: str | None = None

    tagging: list[FGZoneTaggingEntry] = Field(
        default_factory=list
    )

    explicit_fields: set[str] = Field(default_factory=set)
