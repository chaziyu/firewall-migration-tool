"""Cisco ASA time-range -> PAN-OS 11.1 schedules."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from ..models import MigrationDecision, PlannedItem, PlanningStatus, TargetAction, ValidationStatus, stable_id
from ..options import ASAPAMigrationOptions
from ..target.snapshot import canonical_pan_fingerprint
from .naming import DeterministicNamingRegistry
from .source_scope import ScopedASAConfig

_MONTHS = {
    "january": "01", "february": "02", "march": "03", "april": "04", "may": "05", "june": "06",
    "july": "07", "august": "08", "september": "09", "october": "10", "november": "11", "december": "12",
}
_DAYS = {
    "monday": ("monday",), "tuesday": ("tuesday",), "wednesday": ("wednesday",),
    "thursday": ("thursday",), "friday": ("friday",), "saturday": ("saturday",), "sunday": ("sunday",),
    "weekdays": ("monday", "tuesday", "wednesday", "thursday", "friday"),
    "weekend": ("saturday", "sunday"),
    "daily": ("sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday"),
}


def _asa_abs_to_pan(raw_ts: str | None) -> tuple[str | None, datetime | None]:
    if not raw_ts:
        return None, None
    parts = raw_ts.strip().split()
    if len(parts) != 4:
        return None, None
    hhmm, day_s, month_s, year_s = parts
    mm = _MONTHS.get(month_s.lower())
    if not mm or ":" not in hhmm:
        return None, None
    try:
        dt = datetime(int(year_s), int(mm), int(day_s), int(hhmm.split(":")[0]), int(hhmm.split(":")[1]), tzinfo=timezone.utc)
    except ValueError:
        return None, None
    return f"{year_s}/{mm}/{int(day_s):02d}@{hhmm}", dt


@dataclass
class SchedulePlanResult:
    items: list[PlannedItem] = field(default_factory=list)
    decisions: list[MigrationDecision] = field(default_factory=list)
    by_source_name: dict[str, PlannedItem] = field(default_factory=dict)


def plan_schedules(
    scoped: ScopedASAConfig,
    naming: DeterministicNamingRegistry,
    options: ASAPAMigrationOptions,
) -> SchedulePlanResult:
    result = SchedulePlanResult()
    ctx = scoped.scope.selected_context

    for tr in sorted(scoped.time_ranges, key=lambda t: t.name):
        clauses = list(getattr(tr, "clauses", ()) or ())
        abs_c = [c for c in clauses if c.clause_type == "absolute"]
        per_c = [c for c in clauses if c.clause_type == "periodic"]
        sid = stable_id("pan_sched", ctx, tr.name)

        if not clauses or (abs_c and per_c) or len(abs_c) > 1:
            reason = f"Time-range '{tr.name}' cannot be represented 1:1 in PAN-OS schedule; cannot substitute unbounded."
            it = PlannedItem(
                item_id=sid, family="schedule", section="schedule", source_references=(tr.name,),
                source_context=ctx, target_name=None, target_vsys=options.target_vsys,
                planning_status=PlanningStatus.MANUAL_REQUIRED, target_action=TargetAction.NONE,
                validation_status=ValidationStatus.BLOCKED, decision_codes=("UNSUPPORTED_SOURCE_FEATURE",), reasons=(reason,),
            )
            result.items.append(it)
            result.by_source_name[tr.name] = it
            continue

        if abs_c:
            s_pan, s_dt = _asa_abs_to_pan(abs_c[0].start)
            e_pan, e_dt = _asa_abs_to_pan(abs_c[0].end)
            if not s_pan or not e_pan or (s_dt and e_dt and e_dt <= s_dt):
                reason = f"Time-range '{tr.name}' lacks bounded start/end timestamps."
                it = PlannedItem(
                    item_id=sid, family="schedule", section="schedule", source_references=(tr.name,),
                    source_context=ctx, target_name=None, target_vsys=options.target_vsys,
                    planning_status=PlanningStatus.MANUAL_REQUIRED, target_action=TargetAction.NONE,
                    validation_status=ValidationStatus.BLOCKED, decision_codes=("UNSUPPORTED_SOURCE_FEATURE",), reasons=(reason,),
                )
                result.items.append(it)
                result.by_source_name[tr.name] = it
                continue
            window = f"{s_pan}-{e_pan}"
            fields = {"non-recurring": window}
            fp = canonical_pan_fingerprint("schedule", fields)
            alloc = naming.allocate(source_context=ctx, source_kind="time_range", raw_name=tr.name, object_type="schedule", semantic_fingerprint=fp)
            it = PlannedItem(
                item_id=sid, family="schedule", section="schedule", source_references=(tr.name,),
                source_context=ctx, target_name=alloc.target_name, target_vsys=options.target_vsys,
                set_paths=(("schedule", alloc.target_name, "schedule-type", "non-recurring", window),),
                canonical_fields=(("non-recurring", window),),
                planning_status=PlanningStatus.SUPPORTED, target_action=TargetAction.CREATE,
                validation_status=ValidationStatus.CONFLICT if alloc.target_conflict else ValidationStatus.VERIFIED,
            )
            result.items.append(it)
            result.by_source_name[tr.name] = it
            continue

        # Periodic
        day_windows: dict[str, list[str]] = {}
        err = None
        for cl in per_c:
            if cl.end_days and cl.end_days != cl.days or not cl.start or not cl.end or cl.end <= cl.start:
                err = f"Cross-day/cross-midnight periodic window '{cl.raw}' requires manual PAN-OS schedule review."
                break
            win = f"{cl.start}-{cl.end}"
            for d in cl.days:
                for wd in _DAYS.get(d.lower(), ()):
                    day_windows.setdefault(wd, []).append(win)
        if err or not day_windows:
            reason = err or f"Invalid periodic time-range '{tr.name}'."
            it = PlannedItem(
                item_id=sid, family="schedule", section="schedule", source_references=(tr.name,),
                source_context=ctx, target_name=None, target_vsys=options.target_vsys,
                planning_status=PlanningStatus.MANUAL_REQUIRED, target_action=TargetAction.NONE,
                validation_status=ValidationStatus.BLOCKED, decision_codes=("UNSUPPORTED_SOURCE_FEATURE",), reasons=(reason,),
            )
            result.items.append(it)
            result.by_source_name[tr.name] = it
            continue

        fields = {d: tuple(sorted(ws)) for d, ws in day_windows.items()}
        fp = canonical_pan_fingerprint("schedule", fields)
        alloc = naming.allocate(source_context=ctx, source_kind="time_range", raw_name=tr.name, object_type="schedule", semantic_fingerprint=fp)
        paths = tuple(("schedule", alloc.target_name, "schedule-type", "recurring", "weekly", d, w) for d, ws in sorted(day_windows.items()) for w in ws)
        it = PlannedItem(
            item_id=sid, family="schedule", section="schedule", source_references=(tr.name,),
            source_context=ctx, target_name=alloc.target_name, target_vsys=options.target_vsys,
            set_paths=paths, canonical_fields=tuple(sorted(fields.items())),
            planning_status=PlanningStatus.SUPPORTED, target_action=TargetAction.CREATE,
            validation_status=ValidationStatus.CONFLICT if alloc.target_conflict else ValidationStatus.VERIFIED,
        )
        result.items.append(it)
        result.by_source_name[tr.name] = it

    return result
