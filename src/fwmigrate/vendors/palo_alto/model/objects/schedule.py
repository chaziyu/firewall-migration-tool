from __future__ import annotations

from ..common.base import PANNamedSourceModel, PANNestedSourceModel


class PANScheduleRecurring(PANNestedSourceModel):
    daily: list[str] | None = None
    weekly: dict[str, list[str]] | None = None


class PANSchedule(PANNamedSourceModel):
    recurring: PANScheduleRecurring | None = None
    non_recurring: list[str] | None = None
