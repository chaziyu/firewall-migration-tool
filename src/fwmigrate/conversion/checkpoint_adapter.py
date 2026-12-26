"""Shared adapter helper for Check Point -> FortiGate / PAN-OS offline pairs."""

from __future__ import annotations

from typing import Any, Mapping

from . import checkpoint_offline
from .contracts import (
    ConversionDiagnostic,
    ConversionItem,
    ConversionItemStatus,
    ConversionMappingField,
    ConversionStatus,
    PairConversionOutcome,
)

_READY = frozenset({"CREATE", "CONFIGURE"})


def run_checkpoint_adapter(
    analysis: Any,
    *,
    source_digest: str,
    scope: str,
    target_settings: Mapping[str, Any],
    mappings: Mapping[str, Any],
    selected_keys: frozenset[str] | None,
    options_type: Any,
    planner: Any,
    finding_type: Any,
    renderer: Any,
    pair: dict[str, str],
) -> PairConversionOutcome:
    merged = {**dict(target_settings), **dict(mappings)}
    prepared = checkpoint_offline.prepare(
        analysis,
        merged,
        source_digest,
        planning_scope=scope,
        options_type=options_type,
        planner=planner,
        finding_type=finding_type,
        renderer=renderer,
        pair=pair,
    )
    draft = prepared["draft"]
    plan = prepared["_plan"]
    config_rows = draft.get("configuration") or []

    items: list[ConversionItem] = []
    ready_keys: list[str] = []
    for row in config_rows:
        disp = row.get("render_disposition", "")
        blockers = row.get("blockers") or ()
        if disp in _READY and not blockers:
            st = ConversionItemStatus.CONVERTED
            ready_keys.append(row["key"])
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
    for req in draft.get("requirements") or draft.get("decisions") or ():
        if isinstance(req, dict):
            key = str(req.get("key") or "option")
            val = merged.get(key, req.get("value"))
            mapping_fields.append(
                ConversionMappingField(
                    key=key,
                    label=str(req.get("label") or key),
                    family=str(req.get("family") or "general"),
                    value=val,
                    choices=tuple(req.get("choices") or ()),
                    required=bool(req.get("required", True)),
                    status="confirmed" if val not in (None, "") else "pending",
                    reason=req.get("reason"),
                )
            )

    selected = ready_keys if selected_keys is None else [k for k in ready_keys if k in selected_keys]
    if selected:
        artifact = checkpoint_offline.generate(
            prepared,
            source_digest,
            draft["digest"],
            selected,
            renderer=renderer,
            pair=pair,
            coverage=checkpoint_offline.build_coverage,
            inventory=prepared.get("_inventory", ()),
        )
        commands = tuple(artifact["commands"])
        report = dict(artifact["report"])
    else:
        commands = ()
        report = {
            "pair_id": pair["pair_id"],
            "planning_scope": scope,
            "plan_status": "BLOCKED" if items else "NO_CHANGES",
            "findings": [str(f) for f in getattr(plan, "findings", ())],
        }

    diagnostics = [
        ConversionDiagnostic(code="FINDING", severity="warning", message=str(f), family="general")
        for f in getattr(plan, "findings", ())
    ]
    has_blocked = any(i.status is ConversionItemStatus.BLOCKED for i in items)
    if not commands and not ready_keys:
        status = ConversionStatus.NEEDS_INPUT if mapping_fields else ConversionStatus.BLOCKED
    elif has_blocked or scope != "full" or len(selected) < len(ready_keys):
        status = ConversionStatus.PARTIAL
    else:
        status = ConversionStatus.READY

    return PairConversionOutcome(
        status=status,
        commands=commands,
        items=tuple(items),
        mappings=tuple(mapping_fields),
        diagnostics=tuple(diagnostics),
        report=report,
        is_partial=status is not ConversionStatus.READY,
        resolved_settings=dict(draft.get("resolved_options") or merged),
    )


__all__ = ["run_checkpoint_adapter"]
