"""Direct executable Check Point capability helpers (no checkpoint_offline draft/artifact)."""

from __future__ import annotations

from typing import Any, Mapping

from .contracts import (
    AssembledOutput,
    ConversionDiagnostic,
    ConversionItem,
    ConversionItemStatus,
    ConversionStatus,
    UnitContext,
    UnitResult,
)

_READY = frozenset({"CREATE", "CONFIGURE"})


def make_checkpoint_handler(
    family: str,
    *,
    options_type: Any,
    planner_cls: Any,
):
    """Build a direct UnitHandler invoking the Check Point planner directly."""
    def _handler(ctx: UnitContext) -> UnitResult:
        merged = {**dict(ctx.target_settings), **dict(ctx.mappings)}
        try:
            options = options_type(**merged)
        except TypeError as exc:
            raise ValueError("Invalid Check Point conversion options") from exc
        plan = planner_cls().plan(ctx.config, ctx.derived, options, planning_scope=ctx.scope)
        return UnitResult(
            family=family,
            payload={"plan": plan, "options": options},
            report_fragment={"item_count": len(getattr(plan, "items", ()) or ())},
        )
    return _handler


def finalize_checkpoint_units(
    unit_results: Mapping[str, UnitResult],
    *,
    scope: str,
    target_settings: Mapping[str, Any],
    mappings: Mapping[str, Any],
    selected_keys: frozenset[str] | None,
    options_type: Any,
    planner_cls: Any,
    renderer_cls: Any,
    config: Any,
    derived: Any,
) -> AssembledOutput:
    plan = None
    options = None
    for fam in ("policies", "services", "addresses"):
        res = unit_results.get(fam)
        if res is not None and isinstance(res.payload, dict) and res.payload.get("plan") is not None:
            plan = res.payload["plan"]
            options = res.payload.get("options")
            break
    if plan is None:
        merged = {**dict(target_settings), **dict(mappings)}
        options = options_type(**merged)
        plan = planner_cls().plan(config, derived, options, planning_scope=scope)

    renderer = renderer_cls()
    rows = renderer.describe(plan) if hasattr(renderer, "describe") else []
    items: list[ConversionItem] = []
    ready_keys: set[str] = set()
    for row in rows:
        disp = row.get("render_disposition", "")
        blockers = row.get("blocking_reasons") or row.get("blockers") or ()
        key = row.get("key") or row.get("source_name") or ""
        if disp in _READY and not blockers:
            st = ConversionItemStatus.CONVERTED
            ready_keys.add(key)
        elif any("missing" in str(b).lower() or "mapping" in str(b).lower() for b in blockers):
            st = ConversionItemStatus.NEEDS_INPUT
        elif disp == "EXCLUDE":
            st = ConversionItemStatus.EXCLUDED
        else:
            st = ConversionItemStatus.BLOCKED
        items.append(ConversionItem(
            key=key,
            family=str(row.get("family", row.get("source_kind", "general"))),
            source_scope=str(row.get("source_scope", "")),
            source_kind=str(row.get("source_kind", "")),
            source_name=str(row.get("source_name", key)),
            target_kind=str(row.get("target_kind", "")),
            target_name=str(row.get("target_name", "")),
            status=st,
            reason="; ".join(str(b) for b in blockers) or None,
            dependencies=tuple(row.get("dependencies") or ()),
            selectable=st is ConversionItemStatus.CONVERTED,
        ))

    selected = ready_keys if selected_keys is None else (ready_keys & set(selected_keys))
    if hasattr(renderer, "render"):
        rendered = renderer.render(plan, options, approved=selected)
        commands = tuple(getattr(rendered, "commands", ()) or ())
        report = dict(getattr(rendered, "report", {}) or {})
    else:
        commands = ()
        report = {}

    diagnostics = [
        ConversionDiagnostic("FINDING", "warning", str(f), "general")
        for f in getattr(plan, "findings", ()) or ()
    ]
    has_blocked = any(i.status is ConversionItemStatus.BLOCKED for i in items)
    if not commands and not ready_keys:
        status = ConversionStatus.BLOCKED
    elif has_blocked or scope != "full" or len(selected) < len(ready_keys):
        status = ConversionStatus.PARTIAL
    else:
        status = ConversionStatus.READY

    return AssembledOutput(
        status=status,
        commands=commands,
        items=tuple(items),
        mappings=(),
        diagnostics=tuple(diagnostics),
        report=report,
        is_partial=status is not ConversionStatus.READY,
    )


__all__ = ["finalize_checkpoint_units", "make_checkpoint_handler"]
