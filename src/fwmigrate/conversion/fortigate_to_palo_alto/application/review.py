"""Evidence summary for signed offline migration artifacts."""
from ..decisions import PANDecisionMode, PANDecisionReviewState


def decision_evidence(decision_set, target_findings):
    conflicts = {item.decision_key for item in target_findings}
    return {
        item.key: (
            "CONFLICT" if item.key in conflicts else
            item.evidence_source or (
                "ENGINEER" if item.review_state is PANDecisionReviewState.CONFIRMED else "SOURCE"
            )
        )
        for item in decision_set.decisions
    }


def evidence_summary(decision_set, evidence):
    values = [evidence[item.key] for item in decision_set.decisions]
    return {
        "target_backed": values.count("TARGET"),
        "source_only": values.count("SOURCE"),
        "conflicts": values.count("CONFLICT"),
        "required": sum(item.mode == PANDecisionMode.REQUIRED and item.review_state != PANDecisionReviewState.CONFIRMED
                         for item in decision_set.decisions),
        "confirmed": sum(item.review_state == PANDecisionReviewState.CONFIRMED for item in decision_set.decisions),
    }
