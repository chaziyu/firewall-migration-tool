"""Canonical semantic comparison between planned FortiGate items and target snapshot."""

from __future__ import annotations

from dataclasses import replace

from ..models import MigrationDecision, PlannedItem, PlanningStatus, TargetAction, ValidationStatus, stable_id
from ..options import ASAFGMigrationOptions
from .reference_index import TargetReferenceIndex
from .snapshot import FortiGateTargetSnapshot, canonical_semantic_fingerprint, canonical_tokens


def compare_items_with_target(
    items: tuple[PlannedItem, ...],
    snapshot: FortiGateTargetSnapshot | None,
    options: ASAFGMigrationOptions,
) -> tuple[tuple[PlannedItem, ...], tuple[MigrationDecision, ...]]:
    """Compare planned items against target snapshot using canonical semantics."""
    if snapshot is None:
        updated = []
        for item in items:
            if item.planning_status is not PlanningStatus.SUPPORTED:
                updated.append(item)
                continue
            if item.validation_status in {
                ValidationStatus.BLOCKED,
                ValidationStatus.CONFLICT,
                ValidationStatus.DEPENDENCY_BLOCKED,
                ValidationStatus.SEMANTIC_BLOCKED,
            }:
                updated.append(item)
                continue
            updated.append(
                replace(
                    item,
                    validation_status=ValidationStatus.UNVERIFIED,
                    reasons=tuple(dict.fromkeys((*item.reasons, "Target snapshot missing; item remains unverified for deployment."))),
                )
            )
        return tuple(updated), ()

    ref_index = TargetReferenceIndex(snapshot)
    decisions: list[MigrationDecision] = []
    updated_items: list[PlannedItem] = []

    for item in items:
        if item.planning_status is not PlanningStatus.SUPPORTED:
            updated_items.append(item)
            continue
        if item.validation_status in {
            ValidationStatus.BLOCKED,
            ValidationStatus.CONFLICT,
            ValidationStatus.DEPENDENCY_BLOCKED,
            ValidationStatus.SEMANTIC_BLOCKED,
        }:
            updated_items.append(item)
            continue

        if item.family in {"policy", "central_snat", "static_route"}:
            # Ordered rule tables are evaluated by validate_target_rule_ordering rather than name-keyed object reuse.
            updated_items.append(replace(item, validation_status=ValidationStatus.VERIFIED))
            continue

        section = item.section
        vdom = item.target_vdom
        matches = [
            obj
            for obj in snapshot.objects_in(section, vdom, include_global=item.global_scope)
            if obj.name == item.target_name
        ]
        reasons = list(item.reasons)
        codes = list(item.decision_codes)
        action = item.target_action
        vstatus = ValidationStatus.VERIFIED
        new_settings = item.settings

        if len(matches) > 1:
            vstatus = ValidationStatus.CONFLICT
            codes.append("TARGET_NAME_CONFLICT")
            reasons.append(f"Duplicate target entries for {section} '{item.target_name}' in snapshot.")
        elif matches:
            rec = matches[0]
            planned_settings = dict(item.settings)
            rec_settings = {k: canonical_tokens(k, v) for k, v in rec.values.items()}
            planned_fp = canonical_semantic_fingerprint(section, planned_settings)
            existing_fp = canonical_semantic_fingerprint(section, rec_settings)

            if item.family == "interface":
                usage = ref_index.interface_usage(item.target_name or "")
                if planned_fp == existing_fp:
                    action = TargetAction.REUSE
                elif (
                    rec.values.get("type") == "physical"
                    and not usage.has_ip_configured
                    and not usage.is_referenced
                    and not usage.has_non_default_settings
                    and (item.target_name in options.authorized_configure_interfaces or item.target_action is TargetAction.CONFIGURE)
                ):
                    action = TargetAction.CONFIGURE
                    # Only emit additive safe settings
                    new_settings = tuple((k, v) for k, v in item.settings if k in {"ip", "alias", "description", "status"})
                else:
                    vstatus = ValidationStatus.CONFLICT
                    codes.append("TARGET_INTERFACE_CONFLICT")
                    reasons.append(
                        f"Target interface '{item.target_name}' is already in use or differs semantically (usages={usage.usages}, ip={usage.configured_ip})."
                    )
                    decisions.append(
                        MigrationDecision(
                            decision_id=stable_id("dec", "iface-conflict", item.item_id),
                            code="TARGET_INTERFACE_CONFLICT",
                            severity="blocker",
                            source_context=item.source_context,
                            source_reference=",".join(item.source_references),
                            affected_items=(item.item_id,),
                            reason=reasons[-1],
                            required_action="Map to a clean unreferenced physical interface or authorize reuse.",
                        )
                    )
            else:
                if planned_fp == existing_fp:
                    action = TargetAction.REUSE
                else:
                    vstatus = ValidationStatus.CONFLICT
                    codes.append("TARGET_NAME_CONFLICT")
                    reasons.append(f"Target {section} '{item.target_name}' already exists with different canonical settings.")
                    decisions.append(
                        MigrationDecision(
                            decision_id=stable_id("dec", "obj-conflict", item.item_id),
                            code="TARGET_NAME_CONFLICT",
                            severity="blocker",
                            source_context=item.source_context,
                            source_reference=",".join(item.source_references),
                            affected_items=(item.item_id,),
                            reason=reasons[-1],
                            required_action="Reconcile target conflict or enable rename_on_conflict.",
                        )
                    )
        else:
            # Target does not contain this object
            if item.family == "interface" and item.target_action is TargetAction.CONFIGURE:
                vstatus = ValidationStatus.BLOCKED
                codes.append("TARGET_INTERFACE_CONFLICT")
                reasons.append(f"Target physical interface '{item.target_name}' does not exist in snapshot.")
            elif not snapshot.section_is_known(section, vdom):
                vstatus = ValidationStatus.UNVERIFIED
                reasons.append(f"Target snapshot does not include section '{section}' for VDOM '{vdom}'; creation cannot be verified.")

        # Interface subnet overlap check against existing target interfaces
        if item.family == "interface" and vstatus is ValidationStatus.VERIFIED and action is not TargetAction.REUSE:
            ip_pair = dict(new_settings).get("ip")
            if ip_pair and len(ip_pair) == 2 and ip_pair != ("0.0.0.0", "0.0.0.0"):
                overlaps = ref_index.subnet_overlaps(vdom, f"{ip_pair[0]}/{ip_pair[1]}", exclude_iface=item.target_name)
                if overlaps:
                    vstatus = ValidationStatus.CONFLICT
                    codes.append("TARGET_INTERFACE_CONFLICT")
                    reasons.append(f"Subnet overlaps existing target interface(s): {overlaps}")

        updated_items.append(
            replace(
                item,
                settings=new_settings,
                target_action=action,
                validation_status=vstatus,
                decision_codes=tuple(dict.fromkeys(codes)),
                reasons=tuple(dict.fromkeys(reasons)),
            )
        )

    return tuple(updated_items), tuple(decisions)
