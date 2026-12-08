"""Cisco ASA time-range to FortiOS 7.4.6 schedule planning."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from ..models import MigrationDecision, PlannedItem, PlanningStatus, TargetAction, ValidationStatus, stable_id
from ..options import ASAFGMigrationOptions
from ..target.snapshot import canonical_semantic_fingerprint
from .naming import DeterministicNamingRegistry
from .source_scope import ScopedASAConfig

_MONTHS = {
    "january": "01",
    "february": "02",
    "march": "03",
    "april": "04",
    "may": "05",
    "june": "06",
    "july": "07",
    "august": "08",
    "september": "09",
    "october": "10",
    "november": "11",
    "december": "12",
}

_DAY_MAP = {
    "monday": "monday",
    "tuesday": "tuesday",
    "wednesday": "wednesday",
    "thursday": "thursday",
    "friday": "friday",
    "saturday": "saturday",
    "sunday": "sunday",
    "weekdays": ("monday", "tuesday", "wednesday", "thursday", "friday"),
    "weekend": ("saturday", "sunday"),
    "daily": ("sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday"),
}


def _asa_abs_to_fg(raw_ts: str | None) -> tuple[str | None, datetime | None]:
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
    return f"{hhmm} {year_s}/{mm}/{int(day_s):02d}", dt


@dataclass
class SchedulePlanResult:
    items: list[PlannedItem] = field(default_factory=list)
    decisions: list[MigrationDecision] = field(default_factory=list)
    by_source_name: dict[str, PlannedItem] = field(default_factory=dict)


def plan_schedules(
    scoped: ScopedASAConfig,
    naming: DeterministicNamingRegistry,
    options: ASAFGMigrationOptions,
) -> SchedulePlanResult:
    """Convert ASA time-range clauses to FortiOS onetime/recurring/group schedules (never 'always')."""
    result = SchedulePlanResult()
    ctx = scoped.scope.selected_context
    has_tz = bool(getattr(scoped.system_settings, "timezone_name", None)) or options.timezone_confirmed

    for tr in sorted(scoped.time_ranges, key=lambda t: t.name):
        clauses = list(getattr(tr, "clauses", ()) or ())
        abs_clauses = [c for c in clauses if c.clause_type == "absolute"]
        per_clauses = [c for c in clauses if c.clause_type == "periodic"]
        item_id = stable_id("sched", ctx, tr.name)

        if not clauses or getattr(tr, "extraction_status", "EXTRACTED") == "PARSE_ERROR":
            reason = f"Time-range '{tr.name}' is empty or failed parsing; cannot replace with 'always'."
            item = PlannedItem(
                item_id=item_id,
                family="schedule",
                section="firewall schedule recurring",
                source_references=(tr.name,),
                source_context=ctx,
                target_name=None,
                target_vdom=options.target_vdom,
                planning_status=PlanningStatus.MANUAL_REQUIRED,
                target_action=TargetAction.NONE,
                validation_status=ValidationStatus.BLOCKED,
                decision_codes=("UNSUPPORTED_SOURCE_FEATURE",),
                reasons=(reason,),
            )
            result.items.append(item)
            result.by_source_name[tr.name] = item
            continue

        # Multi-clause absolute + periodic intersection cannot be represented 1:1 in FortiOS schedule group (which is a union)
        if abs_clauses and per_clauses:
            reason = (
                f"Time-range '{tr.name}' combines absolute and periodic constraints (intersection); "
                "FortiOS schedule group performs union, not intersection."
            )
            item = PlannedItem(
                item_id=item_id,
                family="schedule",
                section="firewall schedule group",
                source_references=(tr.name,),
                source_context=ctx,
                target_name=None,
                target_vdom=options.target_vdom,
                planning_status=PlanningStatus.MANUAL_REQUIRED,
                target_action=TargetAction.NONE,
                validation_status=ValidationStatus.BLOCKED,
                decision_codes=("UNSUPPORTED_SOURCE_FEATURE",),
                reasons=(reason,),
            )
            result.items.append(item)
            result.by_source_name[tr.name] = item
            result.decisions.append(
                MigrationDecision(
                    decision_id=stable_id("dec", "sched-mix", ctx, tr.name),
                    code="UNSUPPORTED_SOURCE_FEATURE",
                    severity="blocker",
                    source_context=ctx,
                    source_reference=tr.name,
                    affected_items=(item_id,),
                    reason=reason,
                    required_action="Split or manually enforce absolute+periodic schedule intersection.",
                )
            )
            continue

        if abs_clauses and not per_clauses:
            if len(abs_clauses) != 1:
                reason = f"Time-range '{tr.name}' has {len(abs_clauses)} absolute clauses; manual review required."
                item = PlannedItem(
                    item_id=item_id,
                    family="schedule",
                    section="firewall schedule onetime",
                    source_references=(tr.name,),
                    source_context=ctx,
                    target_name=None,
                    target_vdom=options.target_vdom,
                    planning_status=PlanningStatus.MANUAL_REQUIRED,
                    target_action=TargetAction.NONE,
                    validation_status=ValidationStatus.BLOCKED,
                    decision_codes=("UNSUPPORTED_SOURCE_FEATURE",),
                    reasons=(reason,),
                )
                result.items.append(item)
                result.by_source_name[tr.name] = item
                continue

            cl = abs_clauses[0]
            start_fg, start_dt = _asa_abs_to_fg(cl.start)
            end_fg, end_dt = _asa_abs_to_fg(cl.end)
            if not start_fg or not end_fg or (start_dt and end_dt and end_dt <= start_dt):
                reason = f"Time-range '{tr.name}' lacks bounded start/end timestamps; cannot emit unbounded onetime schedule."
                item = PlannedItem(
                    item_id=item_id,
                    family="schedule",
                    section="firewall schedule onetime",
                    source_references=(tr.name,),
                    source_context=ctx,
                    target_name=None,
                    target_vdom=options.target_vdom,
                    planning_status=PlanningStatus.MANUAL_REQUIRED,
                    target_action=TargetAction.NONE,
                    validation_status=ValidationStatus.BLOCKED,
                    decision_codes=("UNSUPPORTED_SOURCE_FEATURE",),
                    reasons=(reason,),
                )
                result.items.append(item)
                result.by_source_name[tr.name] = item
                continue

            settings: tuple[tuple[str, tuple[str, ...]], ...] = (("start", (start_fg,)), ("end", (end_fg,)))
            fp = canonical_semantic_fingerprint("firewall schedule onetime", dict(settings))
            alloc = naming.allocate(
                source_context=ctx,
                source_kind="time_range",
                raw_name=tr.name,
                object_type="schedule_onetime",
                semantic_fingerprint=fp,
            )
            notes = []
            if not has_tz:
                notes.append("Source ASA timezone is unconfirmed; verify FortiGate system timezone matches before deployment.")
            item = PlannedItem(
                item_id=item_id,
                family="schedule",
                section="firewall schedule onetime",
                source_references=(tr.name,),
                source_context=ctx,
                target_name=alloc.target_name,
                target_vdom=options.target_vdom,
                settings=settings,
                planning_status=PlanningStatus.SUPPORTED,
                target_action=TargetAction.CREATE,
                validation_status=ValidationStatus.CONFLICT if alloc.target_conflict else ValidationStatus.VERIFIED,
                reasons=tuple(notes),
            )
            result.items.append(item)
            result.by_source_name[tr.name] = item
            continue

        # Periodic clauses
        part_items: list[PlannedItem] = []
        errs: list[str] = []
        for idx, cl in enumerate(per_clauses, start=1):
            if cl.end_days and cl.end_days != cl.days:
                errs.append(f"Cross-day periodic window '{cl.raw}' cannot be represented in single FortiOS recurring schedule.")
                continue
            if not cl.start or not cl.end:
                errs.append(f"Periodic clause '{cl.raw}' missing start or end clock.")
                continue
            days_expanded: list[str] = []
            for d in cl.days:
                mapped = _DAY_MAP.get(d.lower())
                if isinstance(mapped, tuple):
                    days_expanded.extend(mapped)
                elif isinstance(mapped, str):
                    days_expanded.append(mapped)
            if not days_expanded:
                errs.append(f"Unrecognized days in periodic clause '{cl.raw}'.")
                continue
            # Check cross-midnight (end < start on same day)
            if cl.end <= cl.start:
                errs.append(f"Cross-midnight periodic window '{cl.raw}' requires explicit split review.")
                continue

            c_settings: tuple[tuple[str, tuple[str, ...]], ...] = (
                ("day", tuple(dict.fromkeys(days_expanded))),
                ("start", (cl.start,)),
                ("end", (cl.end,)),
            )
            if len(per_clauses) == 1:
                fp = canonical_semantic_fingerprint("firewall schedule recurring", dict(c_settings))
                alloc = naming.allocate(
                    source_context=ctx,
                    source_kind="time_range",
                    raw_name=tr.name,
                    object_type="schedule_recurring",
                    semantic_fingerprint=fp,
                )
                notes = []
                if not has_tz:
                    notes.append("Source ASA timezone is unconfirmed; verify FortiGate timezone alignment.")
                item = PlannedItem(
                    item_id=item_id,
                    family="schedule",
                    section="firewall schedule recurring",
                    source_references=(tr.name,),
                    source_context=ctx,
                    target_name=alloc.target_name,
                    target_vdom=options.target_vdom,
                    settings=c_settings,
                    planning_status=PlanningStatus.SUPPORTED,
                    target_action=TargetAction.CREATE,
                    validation_status=ValidationStatus.CONFLICT if alloc.target_conflict else ValidationStatus.VERIFIED,
                    reasons=tuple(notes),
                )
                result.items.append(item)
                result.by_source_name[tr.name] = item
                part_items.append(item)
                break
            else:
                fp = canonical_semantic_fingerprint("firewall schedule recurring", dict(c_settings))
                c_alloc = naming.allocate(
                    source_context=ctx,
                    source_kind="time_range_part",
                    raw_name=f"{tr.name}_p{idx}",
                    object_type="schedule_recurring",
                    semantic_fingerprint=fp,
                )
                c_item = PlannedItem(
                    item_id=stable_id("sched", ctx, tr.name, idx),
                    family="schedule",
                    section="firewall schedule recurring",
                    source_references=(tr.name,),
                    source_context=ctx,
                    target_name=c_alloc.target_name,
                    target_vdom=options.target_vdom,
                    settings=c_settings,
                    planning_status=PlanningStatus.SUPPORTED,
                    target_action=TargetAction.CREATE,
                    validation_status=ValidationStatus.CONFLICT if c_alloc.target_conflict else ValidationStatus.VERIFIED,
                )
                result.items.append(c_item)
                part_items.append(c_item)

        if errs:
            reason = "; ".join(errs)
            item = PlannedItem(
                item_id=item_id,
                family="schedule",
                section="firewall schedule recurring",
                source_references=(tr.name,),
                source_context=ctx,
                target_name=None,
                target_vdom=options.target_vdom,
                planning_status=PlanningStatus.MANUAL_REQUIRED,
                target_action=TargetAction.NONE,
                validation_status=ValidationStatus.BLOCKED,
                dependencies=tuple(p.item_id for p in part_items),
                decision_codes=("UNSUPPORTED_SOURCE_FEATURE",),
                reasons=(reason,),
            )
            result.items.append(item)
            result.by_source_name[tr.name] = item
            result.decisions.append(
                MigrationDecision(
                    decision_id=stable_id("dec", "sched-err", ctx, tr.name),
                    code="UNSUPPORTED_SOURCE_FEATURE",
                    severity="blocker",
                    source_context=ctx,
                    source_reference=tr.name,
                    affected_items=(item_id,),
                    reason=reason,
                    required_action="Decompose complex time-range into FortiOS recurring schedules manually.",
                )
            )
        elif len(per_clauses) > 1 and part_items:
            grp_settings = (("member", tuple(p.target_name for p in part_items if p.target_name)),)
            fp = canonical_semantic_fingerprint("firewall schedule group", dict(grp_settings))
            alloc = naming.allocate(
                source_context=ctx,
                source_kind="time_range",
                raw_name=tr.name,
                object_type="schedule_group",
                semantic_fingerprint=fp,
            )
            grp_item = PlannedItem(
                item_id=item_id,
                family="schedule",
                section="firewall schedule group",
                source_references=(tr.name,),
                source_context=ctx,
                target_name=alloc.target_name,
                target_vdom=options.target_vdom,
                settings=grp_settings,
                planning_status=PlanningStatus.SUPPORTED,
                target_action=TargetAction.CREATE,
                validation_status=ValidationStatus.CONFLICT if alloc.target_conflict else ValidationStatus.VERIFIED,
                dependencies=tuple(p.item_id for p in part_items),
            )
            result.items.append(grp_item)
            result.by_source_name[tr.name] = grp_item

    result.decisions.extend(naming.decisions)
    return result
