"""Unified ConversionAdapter for PAN-OS -> FortiGate 7.4.6."""

from __future__ import annotations

from dataclasses import asdict, replace
from typing import Any, Mapping

from ..contracts import (
    ConversionCapability,
    ConversionDiagnostic,
    ConversionItem,
    ConversionItemStatus,
    ConversionMappingField,
    ConversionStatus,
    PairConversionOutcome,
)
from .capabilities import CAPABILITIES
from .design.proposals import build_target_proposals
from .options import FGMigrationOptions
from .planner import PaloAltoToFortiGatePlanner
from .planning.source_findings import classify_validation_findings
from .planning.source_scope import identity, in_scope, select_source_scope, source_scopes
from .rendering.renderer import FGCLIRenderer
from .requirements import build_mapping_requirements

_READY = frozenset({"CREATE", "CONFIGURE"})


def _classify_item(row: dict[str, Any]) -> ConversionItemStatus:
    disp = row.get("render_disposition", "")
    blockers = row.get("blocking_reasons") or row.get("blockers") or ()
    if disp in _READY and not blockers:
        return ConversionItemStatus.CONVERTED
    if disp == "REUSE":
        return ConversionItemStatus.CONVERTED
    if any("missing" in str(b).lower() or "mapping" in str(b).lower() or "required" in str(b).lower() for b in blockers):
        return ConversionItemStatus.NEEDS_INPUT
    if disp == "EXCLUDE":
        return ConversionItemStatus.EXCLUDED
    return ConversionItemStatus.BLOCKED


class PaloAltoToFortiGateAdapter:
    pair_id = "palo_alto_to_fortigate"
    source_vendor = "palo_alto"
    target_vendor = "fortigate"
    target_version = "7.4.6"
    converter_version = "1"

    def capabilities(self) -> tuple[ConversionCapability, ...]:
        return CAPABILITIES

    def convert(
        self,
        analysis: Any,
        *,
        source_digest: str,
        scope: str,
        target_settings: Mapping[str, Any],
        mappings: Mapping[str, Any],
        selected_keys: frozenset[str] | None = None,
        unit_cache: Any | None = None,
        dirty_families: frozenset[str] | None = None,
    ) -> PairConversionOutcome:
        merged_options: dict[str, Any] = {**dict(target_settings), **dict(mappings)}
        try:
            requested = FGMigrationOptions(**merged_options)
        except TypeError as exc:
            raise ValueError("Invalid PAN-OS to FortiGate conversion options") from exc

        source = getattr(analysis, "config", analysis)
        derived = getattr(analysis, "derived", None)
        parsed, proposals = build_target_proposals(source, derived, requested, planning_scope=scope)
        sel_scope, _ = select_source_scope(source, parsed)
        if requested.policy_settings:
            rules = {identity(rule, "policy"): rule for rule in source.security_rules if sel_scope and in_scope(rule, sel_scope)}
            for key, fields in requested.policy_settings.items():
                if key not in rules or any(getattr(rules[key], field) is not None for field in fields):
                    raise ValueError("Policy choices cannot override explicit source values or select another scope")

        if scope == "full":
            raw_reqs = build_mapping_requirements(source, derived, parsed)
        else:
            raw_reqs = [
                {"key": "source_scope", "label": "Source device / VSYS", "choices": source_scopes(source), "value": parsed.source_scope},
                {"key": "vdom", "label": "Target VDOM", "value": parsed.vdom},
            ]
        proposed_map = {row["key"]: row for row in proposals}
        mapping_fields: list[ConversionMappingField] = []
        for req in raw_reqs:
            key = req["key"]
            val = req.get("value")
            prop = proposed_map.get(key)
            mapping_fields.append(
                ConversionMappingField(
                    key=key,
                    label=req.get("label", key),
                    family=req.get("family", "general"),
                    value=val,
                    suggested_value=prop.get("value") if prop else req.get("suggested_value"),
                    required=bool(req.get("required", True)),
                    choices=tuple(req.get("choices") or ()),
                    status="confirmed" if val not in (None, "") else "pending",
                    reason=req.get("reason") or (prop.get("evidence_source") if prop else None),
                )
            )

        plan = PaloAltoToFortiGatePlanner().plan(source, derived, parsed, planning_scope=scope)
        sel_scope, _ = select_source_scope(source, parsed)
        validation = getattr(analysis, "validation", None)
        issues = getattr(validation, "issues", ()) if validation is not None else ()
        findings = classify_validation_findings(issues, plan.items, sel_scope)
        if findings:
            plan = replace(
                plan,
                scoped_findings=tuple(dict.fromkeys((*plan.scoped_findings, *findings))),
                findings=tuple(dict.fromkeys((*plan.findings, *(f.message for f in findings if f.scope == "GLOBAL_FATAL")))),
            )

        renderer = FGCLIRenderer()
        rows = renderer.describe(plan)
        items: list[ConversionItem] = []
        ready_keys: set[str] = set()
        for row in rows:
            st = _classify_item(row)
            key = row["key"]
            if st is ConversionItemStatus.CONVERTED:
                ready_keys.add(key)
            blockers = row.get("blocking_reasons") or row.get("blockers") or ()
            items.append(
                ConversionItem(
                    key=key,
                    family=row.get("family", row.get("object_type", "general")),
                    source_scope=str(row.get("source_scope", parsed.source_scope or "")),
                    source_kind=str(row.get("source_kind", row.get("object_type", ""))),
                    source_name=str(row.get("source_name", key)),
                    target_kind=str(row.get("target_kind", "")),
                    target_name=str(row.get("target_name", "")),
                    status=st,
                    reason="; ".join(str(b) for b in blockers) or None,
                    dependencies=tuple(row.get("dependencies") or ()),
                    selectable=st is ConversionItemStatus.CONVERTED,
                )
            )

        approved = ready_keys if selected_keys is None else (ready_keys & set(selected_keys))
        rendered = renderer.render(plan, parsed, approved=approved)

        diagnostics: list[ConversionDiagnostic] = []
        for f in plan.scoped_findings:
            diagnostics.append(
                ConversionDiagnostic(
                    code=getattr(f, "code", "SCOPED_FINDING"),
                    severity="error" if getattr(f, "scope", "") == "GLOBAL_FATAL" else "warning",
                    message=getattr(f, "message", str(f)),
                    family="general",
                )
            )

        plan_status = rendered.report.get("plan_status", "PARTIAL")
        if scope != "full":
            plan_status = "PARTIAL"
        if not rendered.commands and not ready_keys:
            pending_req = any(m.required and m.status == "pending" for m in mapping_fields)
            status = ConversionStatus.NEEDS_INPUT if pending_req else ConversionStatus.BLOCKED
        elif plan_status == "READY":
            status = ConversionStatus.READY
        elif plan_status == "READY_NO_CHANGES":
            status = ConversionStatus.NO_CHANGES
        else:
            status = ConversionStatus.PARTIAL

        effective = (
            [{**asdict(r), "identity": list(r.identity)} for r in derived.effective_values if r.identity[0] == parsed.source_scope]
            if derived is not None and scope == "full"
            else []
        )
        return PairConversionOutcome(
            status=status,
            commands=tuple(rendered.commands),
            items=tuple(items),
            mappings=tuple(mapping_fields),
            diagnostics=tuple(diagnostics),
            report={
                **rendered.report,
                "target_proposals": proposals,
                "effective_values": effective,
            },
            is_partial=status in {ConversionStatus.PARTIAL, ConversionStatus.NEEDS_INPUT, ConversionStatus.BLOCKED} or scope != "full",
            resolved_settings={"source_scope": parsed.source_scope, "vdom": parsed.vdom},
        )


__all__ = ["PaloAltoToFortiGateAdapter"]
