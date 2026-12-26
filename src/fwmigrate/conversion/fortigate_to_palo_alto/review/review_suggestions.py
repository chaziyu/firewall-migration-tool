"""Editable review prefill from existing deterministic evidence."""

from dataclasses import replace

from ..decisions import PANDecisionMode, PANDecisionReviewState, PANMigrationDecisionSet


def apply_review_suggestions(decisions, *, candidates=None):
    updated = []
    for decision in decisions.decisions:
        if decision.review_state is PANDecisionReviewState.CONFIRMED or decision.mode in {
            PANDecisionMode.AUTO, PANDecisionMode.UNSUPPORTED,
        }:
            updated.append(decision)
            continue
        options = (candidates or {}).get(decision.key, ())
        matching = [item for item in options if item["value"] == decision.suggested_value]
        blocked = len(matching) > 1 or any(not item.get("available", True) or item.get("contested") for item in matching)
        if decision.target_field == "target_interface":
            blocked = blocked or not (len(matching) == 1 and matching[0].get("class") == "STRONG"
                and matching[0].get("available", True) and not matching[0].get("contested"))
        if blocked:
            decision = replace(decision, suggested_value=None, value=None, mode=PANDecisionMode.REQUIRED,
                reason="No unique, available target suggestion.",
                evidence_source=None, evidence_type=None, evidence_value=None, target_object=None,
                evidence_target_digest=None, evidence_target_device=None)
        updated.append(decision)
    return PANMigrationDecisionSet(tuple(updated))
