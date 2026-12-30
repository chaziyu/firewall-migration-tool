"""PAN-OS schedule semantic derivation (recurring and non-recurring)."""

from __future__ import annotations

from dataclasses import dataclass

from fwmigrate.vendors.palo_alto.model.common.scope import PANSourceScope


@dataclass(frozen=True, slots=True)
class PANDerivedSchedule:
    name: str | None
    source_scope: PANSourceScope | None
    source_path: str
    kind: str
    daily: tuple[str, ...] = ()
    weekly: tuple[tuple[str, tuple[str, ...]], ...] = ()
    non_recurring: tuple[str, ...] = ()
    source_order: int | None = None


def transform_schedules(schedules) -> tuple[PANDerivedSchedule, ...]:
    """Classify PAN-OS schedules into recurring, non-recurring, mixed, or unknown."""
    result: list[PANDerivedSchedule] = []
    for sched in schedules:
        recurring = sched.recurring
        daily = tuple(recurring.daily or ()) if recurring else ()
        weekly = (
            tuple((day, tuple(ranges or ())) for day, ranges in (recurring.weekly or {}).items())
            if recurring
            else ()
        )
        non_recurring = tuple(sched.non_recurring or ())
        has_rec = bool(daily or weekly)
        has_non_rec = bool(non_recurring)
        kind = (
            "mixed"
            if has_rec and has_non_rec
            else "recurring"
            if has_rec
            else "non-recurring"
            if has_non_rec
            else "unknown"
        )
        result.append(
            PANDerivedSchedule(
                name=sched.name,
                source_scope=sched.scope,
                source_path=sched.source_path,
                kind=kind,
                daily=daily,
                weekly=weekly,
                non_recurring=non_recurring,
                source_order=sched.source_order,
            )
        )
    return tuple(result)


__all__ = ["PANDerivedSchedule", "transform_schedules"]
