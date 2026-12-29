from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGScheduleGroup(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    members: list[str] = Field(default_factory=list)
    color: int | None = None
    fabric_object: str | None = None


class FGOneTimeSchedule(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    start: str | None = None
    end: str | None = None
    start_utc: str | None = None
    end_utc: str | None = None
    expiration_days: int | None = None
    color: int | None = None
    fabric_object: str | None = None


class FGRecurringSchedule(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    days: list[str] = Field(default_factory=list)
    start: str | None = None
    end: str | None = None
    color: int | None = None
    fabric_object: str | None = None
