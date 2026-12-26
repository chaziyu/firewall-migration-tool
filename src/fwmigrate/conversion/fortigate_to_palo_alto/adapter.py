"""Unified ConversionAdapter for FortiGate -> PAN-OS 11.1.

Delegates directly to the pair's existing planner, semantic validators, and
PANSetRenderer without the legacy draft/approval/decision-document round trip.
"""

from __future__ import annotations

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
from .decisions import (
    PANDecisionMode,
    PANDecisionReviewState,
    build_decision_set,
)
from .pipeline import run_migration_pipeline
from .requirements import build_mapping_requirements


def _family_for_kind(kind: str) -> str:
    k = (kind or "").casefold()
    if "address" in k:
        return "addresses"
    if "service" in k:
        return "services"
    if "schedule" in k:
        return "schedules"
    if "interface" in k or "management_profile" in k:
        return "interfaces"
    if "zone" in k:
        return "zones"
    if "route" in k:
        return "routing"
    if "vip" in k or "ippool" in k or "nat" in k or "snat" in k:
        return "nat"
    if "policy" in k:
        return "policies"
    if "vpn" in k or "ike" in k or "ipsec" in k:
        return "vpn"
    if "dhcp" in k:
        return "dhcp"
    return "general"


def _apply_flat_mappings(decisions, mappings: Mapping[str, Any]):
    """Apply flat `{decision_key: value}` overrides onto a decision set."""
    if not mappings:
        return decisions
    from dataclasses import replace

    from .decisions import PANMigrationDecisionSet

    updated = []
    for item in decisions.decisions:
        if item.key in mappings:
            raw = mappings[item.key]
            if raw is None or (isinstance(raw, str) and not raw.strip()):
                updated.append(replace(item, value=None, review_state=PANDecisionReviewState.PENDING))
            else:
                val = raw.strip() if isinstance(raw, str) else str(raw)
                updated.append(
                    replace(
                        item,
                        value=val,
                        review_state=PANDecisionReviewState.CONFIRMED,
                        evidence_source="ENGINEER",
                        evidence_type="EXPLICIT_MAPPING",
                        evidence_value=val,
                        target_object=val,
                    )
                )
        else:
            updated.append(item)
    return PANMigrationDecisionSet(tuple(updated))


class FortiGateToPaloAltoAdapter:
    pair_id = "fortigate_to_palo_alto"
    source_vendor = "fortigate"
    target_vendor = "palo_alto"
    target_version = "11.1"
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
        config = analysis.extracted.config
        derived = analysis.derived
        source_inventory = getattr(analysis.extracted, "source_objects", None)

        conv_settings = dict(target_settings)
        conv_settings["planning_scope"] = scope
        service_names = dict(conv_settings.pop("service_names", {}))
        if isinstance(mappings.get("service_names"), dict):
            service_names.update(mappings["service_names"])

        # Build decisions from current requirements, then apply user-supplied mappings.
        requirements = build_mapping_requirements(
            config,
            derived,
            include_configuration=True,
            planning_scope=scope,
        )
        base_decisions = build_decision_set(config, derived, requirements)
        decisions = _apply_flat_mappings(base_decisions, mappings)

        options_dict: dict[str, Any] = {
            "service_names": service_names,
            "conversion_settings": conv_settings,
        }
        result = run_migration_pipeline(
            config,
            derived,
            decisions=decisions,
            options=options_dict,
            source_digest=source_digest,
            approved_item_keys=selected_keys,
            workflow_mode="OFFLINE_EXPORT",
            include_interface_zones=False,
            source_inventory=source_inventory,
        )

        # Map decisions -> unified ConversionMappingField list.
        mapping_fields: list[ConversionMappingField] = []
        for dec in result.decisions.decisions:
            if dec.mode is PANDecisionMode.UNSUPPORTED:
                continue
            status = (
                "auto"
                if dec.mode is PANDecisionMode.AUTO
                else "confirmed"
                if dec.review_state is PANDecisionReviewState.CONFIRMED and dec.value
                else "pending"
            )
            mapping_fields.append(
                ConversionMappingField(
                    key=dec.key,
                    label=f"{dec.source_kind} '{dec.source_name}' → {dec.target_field}",
                    family=_family_for_kind(dec.source_kind),
                    value=dec.value,
                    suggested_value=getattr(dec, "suggested_value", None),
                    required=dec.mode is PANDecisionMode.REQUIRED,
                    choices=tuple(getattr(dec, "choices", ()) or ()),
                    status=status,
                    reason=getattr(dec, "reason", None),
                    source_scope=dec.source_vdom or "root",
                    source_name=dec.source_name,
                )
            )

        # Map rendered report items -> unified ConversionItem list.
        report_items = result.rendered.report.get("items", ())
        issue_messages = {
            item["code"]: item["message"]
            for item in result.rendered.report.get("issue_summary", ())
        }
        items: list[ConversionItem] = []
        for row in report_items:
            disp = row.get("render_disposition", "")
            blockers = row.get("render_blockers") or ()
            if row.get("command_renderable") and disp != "BLOCK":
                item_status = ConversionItemStatus.CONVERTED
                reason = None
            elif disp == "REUSE" or row.get("satisfied"):
                item_status = ConversionItemStatus.CONVERTED
                reason = None
            elif any("MISSING" in str(b) or "PENDING" in str(b) or "DECISION" in str(b) for b in blockers):
                item_status = ConversionItemStatus.NEEDS_INPUT
                reason = "; ".join(issue_messages.get(b, b) for b in blockers) or "Mapping input required"
            elif disp == "EXCLUDE" or row.get("scope_excluded"):
                item_status = ConversionItemStatus.EXCLUDED
                reason = "; ".join(issue_messages.get(b, b) for b in blockers) or "Excluded within supported scope"
            else:
                item_status = ConversionItemStatus.BLOCKED
                reason = "; ".join(issue_messages.get(b, b) for b in blockers) or "Blocked by validation or dependency"

            items.append(
                ConversionItem(
                    key=row.get("item_key") or f"{row.get('source_vdom','')}:{row.get('source_kind','')}:{row.get('source_name','')}",
                    family=_family_for_kind(row.get("source_kind", "")),
                    source_scope=row.get("source_vdom") or "root",
                    source_kind=row.get("source_kind", ""),
                    source_name=row.get("source_name", ""),
                    target_kind=row.get("target_object_type", ""),
                    target_name=row.get("target_name", ""),
                    status=item_status,
                    reason=reason,
                    dependencies=tuple(row.get("dependencies") or ()),
                    selectable=item_status is ConversionItemStatus.CONVERTED,
                )
            )

        # Concise diagnostics scoped to supported conversion work.
        diagnostics: list[ConversionDiagnostic] = []
        for finding in result.target_findings:
            diagnostics.append(
                ConversionDiagnostic(
                    code=getattr(finding, "code", "TARGET_FINDING"),
                    severity=getattr(finding, "severity", "warning"),
                    message=getattr(finding, "message", str(finding)),
                    family=_family_for_kind(getattr(finding, "source_kind", "")),
                    source_scope=getattr(finding, "source_vdom", "") or "",
                    source_name=getattr(finding, "source_name", "") or "",
                )
            )
        for finding in result.target_plan_findings:
            diagnostics.append(
                ConversionDiagnostic(
                    code=getattr(finding, "code", "PLAN_FINDING"),
                    severity=getattr(finding, "severity", "warning"),
                    message=getattr(finding, "message", str(finding)),
                    family=_family_for_kind(getattr(finding, "source_kind", "")),
                    source_scope=getattr(finding, "source_vdom", "") or "",
                    source_name=getattr(finding, "source_name", "") or "",
                )
            )
        for guidance in result.support_guidance:
            diagnostics.append(
                ConversionDiagnostic(
                    code=getattr(guidance, "code", "GUIDANCE"),
                    severity=getattr(guidance, "severity", "info"),
                    message=getattr(guidance, "message", str(guidance)),
                    family=_family_for_kind(getattr(guidance, "source_kind", "")),
                    source_scope=getattr(guidance, "source_vdom", "") or "",
                    source_name=getattr(guidance, "source_name", "") or "",
                )
            )

        raw_status = result.artifact_status
        if raw_status == "READY_NO_CHANGES":
            status = ConversionStatus.NO_CHANGES
        elif raw_status == "READY":
            status = ConversionStatus.READY
        elif result.unresolved_decisions and not result.rendered.commands:
            status = ConversionStatus.NEEDS_INPUT
        elif result.rendered.commands:
            status = ConversionStatus.PARTIAL
        else:
            status = ConversionStatus.BLOCKED

        return PairConversionOutcome(
            status=status,
            commands=tuple(result.rendered.commands),
            items=tuple(items),
            mappings=tuple(mapping_fields),
            diagnostics=tuple(diagnostics),
            report=dict(result.rendered.report),
            is_partial=status in {ConversionStatus.PARTIAL, ConversionStatus.NEEDS_INPUT, ConversionStatus.BLOCKED} or scope != "full",
            resolved_settings=conv_settings,
        )


__all__ = ["FortiGateToPaloAltoAdapter"]
