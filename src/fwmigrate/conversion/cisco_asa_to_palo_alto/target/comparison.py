"""Canonical target comparison and rule-ordering safety for PAN-OS 11.1."""

from __future__ import annotations

from dataclasses import replace

from ..models import MigrationDecision, PlannedItem, PlanningStatus, TargetAction, ValidationStatus, stable_id
from ..options import ASAPAMigrationOptions
from .snapshot import PANTargetSnapshot, canonical_pan_fingerprint


def compare_items_with_target(
    items: tuple[PlannedItem, ...],
    snapshot: PANTargetSnapshot | None,
    options: ASAPAMigrationOptions,
) -> tuple[tuple[PlannedItem, ...], tuple[MigrationDecision, ...]]:
    if snapshot is None:
        updated = []
        for item in items:
            if item.planning_status is not PlanningStatus.SUPPORTED or item.validation_status in {
                ValidationStatus.BLOCKED,
                ValidationStatus.CONFLICT,
                ValidationStatus.DEPENDENCY_BLOCKED,
                ValidationStatus.SEMANTIC_BLOCKED,
            }:
                updated.append(item)
            else:
                updated.append(
                    replace(
                        item,
                        validation_status=ValidationStatus.UNVERIFIED,
                        reasons=tuple(dict.fromkeys((*item.reasons, "Target PAN-OS snapshot missing; unverified for deployment."))),
                    )
                )
        return tuple(updated), ()

    decisions: list[MigrationDecision] = []
    updated_items: list[PlannedItem] = []

    # Check populated rulebases for security-rule / nat-rule / static-route
    for item in items:
        if item.planning_status is not PlanningStatus.SUPPORTED or item.validation_status in {
            ValidationStatus.BLOCKED,
            ValidationStatus.CONFLICT,
            ValidationStatus.DEPENDENCY_BLOCKED,
            ValidationStatus.SEMANTIC_BLOCKED,
        }:
            updated_items.append(item)
            continue

        if item.family in {"security_rule", "nat_rule", "static_route"}:
            existing_rules = snapshot.objects_in(item.section, item.target_vsys)
            if existing_rules and item.target_action is not TargetAction.REUSE:
                code = "POLICY_ORDER_CONFLICT" if item.family == "security_rule" else "NAT_PRECEDENCE_CONFLICT" if item.family == "nat_rule" else "UNKNOWN_ROUTE_STATE"
                reason = f"Target PAN-OS '{item.section}' already has {len(existing_rules)} rule(s); insertion blocked without anchor proof."
                decisions.append(
                    MigrationDecision(
                        decision_id=stable_id("dec", "pan-rule-order", item.item_id),
                        code=code,
                        severity="blocker",
                        source_context=item.source_context,
                        source_reference=",".join(item.source_references),
                        affected_items=(item.item_id,),
                        reason=reason,
                        required_action="Empty target rulebase or verify insertion position manually.",
                    )
                )
                updated_items.append(
                    replace(
                        item,
                        validation_status=ValidationStatus.BLOCKED,
                        decision_codes=tuple(dict.fromkeys((*item.decision_codes, code))),
                        reasons=tuple(dict.fromkeys((*item.reasons, reason))),
                    )
                )
                continue
            updated_items.append(replace(item, validation_status=ValidationStatus.VERIFIED))
            continue

        matches = [obj for obj in snapshot.objects_in(item.section, item.target_vsys) if obj.name == item.target_name]
        if len(matches) > 1:
            updated_items.append(
                replace(
                    item,
                    validation_status=ValidationStatus.CONFLICT,
                    decision_codes=tuple(dict.fromkeys((*item.decision_codes, "TARGET_NAME_CONFLICT"))),
                    reasons=tuple(dict.fromkeys((*item.reasons, f"Duplicate target objects named '{item.target_name}' in snapshot."))),
                )
            )
            continue
        if matches:
            rec = matches[0]
            planned_fp = canonical_pan_fingerprint(item.section, item.fields_dict())
            existing_fp = canonical_pan_fingerprint(item.section, rec.values)
            if planned_fp == existing_fp:
                updated_items.append(replace(item, target_action=TargetAction.REUSE, validation_status=ValidationStatus.VERIFIED))
            elif (
                item.family == "interface"
                and item.target_name in options.authorized_configure_interfaces
                and not rec.values.get("ip")
                and not any(
                    obj.section == "zone" and item.target_name in (obj.values.get("interfaces") or ())
                    for obj in snapshot.objects
                )
            ):
                updated_items.append(replace(item, target_action=TargetAction.CONFIGURE, validation_status=ValidationStatus.VERIFIED))
            else:
                code = "TARGET_INTERFACE_CONFLICT" if item.family == "interface" else "TARGET_NAME_CONFLICT"
                reason = f"Target PAN-OS {item.section} '{item.target_name}' already exists with different semantics."
                decisions.append(
                    MigrationDecision(
                        decision_id=stable_id("dec", "pan-conflict", item.item_id),
                        code=code,
                        severity="blocker",
                        source_context=item.source_context,
                        source_reference=",".join(item.source_references),
                        affected_items=(item.item_id,),
                        reason=reason,
                        required_action="Resolve target object conflict or enable rename_on_conflict.",
                    )
                )
                updated_items.append(
                    replace(
                        item,
                        validation_status=ValidationStatus.CONFLICT,
                        decision_codes=tuple(dict.fromkeys((*item.decision_codes, code))),
                        reasons=tuple(dict.fromkeys((*item.reasons, reason))),
                    )
                )
        else:
            if not snapshot.section_is_known(item.section, item.target_vsys):
                updated_items.append(
                    replace(
                        item,
                        validation_status=ValidationStatus.UNVERIFIED,
                        reasons=tuple(dict.fromkeys((*item.reasons, f"Target snapshot missing section '{item.section}'."))),
                    )
                )
            else:
                updated_items.append(replace(item, validation_status=ValidationStatus.VERIFIED))

    return tuple(updated_items), tuple(decisions)
