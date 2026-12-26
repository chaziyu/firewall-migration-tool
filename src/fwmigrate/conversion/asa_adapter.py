"""Shared adapter helper for Cisco ASA -> FortiGate / PAN-OS offline pairs."""

from __future__ import annotations

from dataclasses import replace
from typing import Any, Callable, Mapping

from .asa_offline import describe_plan_items, project_selected_plan
from .contracts import (
    ConversionDiagnostic,
    ConversionItem,
    ConversionItemStatus,
    ConversionMappingField,
    ConversionStatus,
    PairConversionOutcome,
)

_READY = frozenset({"CREATE", "CONFIGURE"})


def run_asa_adapter(
    analysis: Any,
    *,
    scope: str,
    target_settings: Mapping[str, Any],
    mappings: Mapping[str, Any],
    selected_keys: frozenset[str] | None,
    options_cls: Any,
    plan_fn: Callable[..., Any],
    finalize_fn: Callable[[Any], Any],
    validate_schema_fn: Callable[[Any], list[Any]],
    validate_refs_fn: Callable[[Any], Any],
    validate_order_fn: Callable[[Any], Any] | None,
    render_fn: Callable[..., tuple[tuple[str, ...], str]],
    report_fn: Callable[..., dict[str, Any]],
    target_scope_attr: str,
) -> PairConversionOutcome:
    merged = {**dict(target_settings), **dict(mappings)}
    try:
        requested = options_cls(**merged)
    except TypeError as exc:
        raise ValueError("Invalid Cisco ASA conversion options") from exc

    source = getattr(analysis, "config", analysis)
    derived = getattr(analysis, "derived", None)
    plan = plan_fn(source, derived, requested, planning_scope=scope)

    schema_errs = list(validate_schema_fn(plan))
    if validate_order_fn is not None:
        ref_errs = list(validate_refs_fn(plan))
        order_errs = list(validate_order_fn(plan))
    else:
        ref_raw, order_raw = validate_refs_fn(plan)
        ref_errs, order_errs = list(ref_raw), list(order_raw)

    all_errs = [*schema_errs, *ref_errs, *order_errs]
    if all_errs:
        plan = replace(
            plan,
            deployment_ready=False,
            deployment_blockers=tuple(dict.fromkeys((*plan.deployment_blockers, *all_errs))),
        )
        plan = finalize_fn(plan)

    rows = describe_plan_items(plan, target_scope_attr=target_scope_attr)
    items: list[ConversionItem] = []
    ready_keys: set[str] = set()
    for row in rows:
        disp = row.get("render_disposition", "")
        blockers = row.get("blockers") or ()
        if disp in _READY and not blockers:
            st = ConversionItemStatus.CONVERTED
            ready_keys.add(row["key"])
        elif any("missing" in str(b).lower() or "mapping" in str(b).lower() for b in blockers):
            st = ConversionItemStatus.NEEDS_INPUT
        elif disp == "EXCLUDE":
            st = ConversionItemStatus.EXCLUDED
        else:
            st = ConversionItemStatus.BLOCKED
        items.append(
            ConversionItem(
                key=row["key"],
                family=str(row.get("family", row.get("source_kind", "general"))),
                source_scope=str(row.get("source_scope", "")),
                source_kind=str(row.get("source_kind", "")),
                source_name=str(row.get("source_name", row["key"])),
                target_kind=str(row.get("target_kind", "")),
                target_name=str(row.get("target_name", "")),
                status=st,
                reason="; ".join(str(b) for b in blockers) or None,
                dependencies=tuple(row.get("dependencies") or ()),
                selectable=st is ConversionItemStatus.CONVERTED,
            )
        )

    mapping_fields: list[ConversionMappingField] = []
    for req in getattr(plan, "target_requirements", ()) or ():
        if isinstance(req, dict):
            key = str(req.get("key") or req.get("name") or "option")
            mapping_fields.append(
                ConversionMappingField(
                    key=key,
                    label=str(req.get("label") or key),
                    family=str(req.get("family") or "general"),
                    value=merged.get(key, req.get("value")),
                    required=bool(req.get("required", True)),
                    status="confirmed" if merged.get(key) not in (None, "") else "pending",
                    reason=req.get("reason"),
                )
            )

    selected = ready_keys if selected_keys is None else (ready_keys & set(selected_keys))
    if selected:
        projected = project_selected_plan(plan, selected)
        commands, cmd_sha = render_fn(projected, mode="candidate")
    else:
        commands, cmd_sha = (), ""

    diagnostics = [
        ConversionDiagnostic(code="SCHEMA_ERROR", severity="error", message=str(e), family="general")
        for e in schema_errs
    ] + [
        ConversionDiagnostic(code="REFERENCE_ERROR", severity="error", message=str(e), family="general")
        for e in ref_errs
    ] + [
        ConversionDiagnostic(code="ORDERING_ERROR", severity="error", message=str(e), family="general")
        for e in order_errs
    ]
    for f in getattr(plan, "findings", ()) or ():
        diagnostics.append(ConversionDiagnostic(code="FINDING", severity="warning", message=str(f), family="general"))

    has_blocked = any(i.status is ConversionItemStatus.BLOCKED for i in items)
    if not commands and not ready_keys:
        status = ConversionStatus.NEEDS_INPUT if mapping_fields else ConversionStatus.BLOCKED
    elif has_blocked or scope != "full" or len(selected) < len(ready_keys):
        status = ConversionStatus.PARTIAL
    else:
        status = ConversionStatus.READY

    return PairConversionOutcome(
        status=status,
        commands=tuple(commands),
        items=tuple(items),
        mappings=tuple(mapping_fields),
        diagnostics=tuple(diagnostics),
        report=report_fn(
            plan,
            command_sha256=cmd_sha,
            command_count=len(commands),
            planning_scope=scope,
            selected_count=len(selected),
            total_count=len(rows),
        ),
        is_partial=status is not ConversionStatus.READY,
        resolved_settings=requested.to_dict() if hasattr(requested, "to_dict") else dict(merged),
    )


__all__ = ["run_asa_adapter"]
