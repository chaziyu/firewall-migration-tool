from __future__ import annotations

from pydantic import Field

from .common import CheckPointObjectReference, CheckPointSourceObject


class CPTime(CheckPointSourceObject):
    hours_ranges: list[dict] | None = None
    recurrence: dict | None = None
    start: dict | str | None = None
    end: dict | str | None = None
    start_now: bool | None = Field(default=None, alias="start-now")
    end_never: bool | None = Field(default=None, alias="end-never")
    # Native source values are separate from API schedule semantics.
    backup_schedule_recurrence: dict | None = None
    backup_time_periods: list[dict[str, int]] | None = None
    backup_time_encoding: str | None = None


class CPTimeGroup(CheckPointSourceObject):
    members: list[CheckPointObjectReference | str] | None = None

__all__ = ["CPTime", "CPTimeGroup"]
