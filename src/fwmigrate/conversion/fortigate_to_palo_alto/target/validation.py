"""Report-only validation of confirmed FortiGate mappings for offline PAN-OS export."""

from dataclasses import dataclass

from fwmigrate.conversion.fortigate_to_palo_alto.decisions import PANDecisionMode, PANDecisionReviewState, PANMigrationDecisionSet


@dataclass(frozen=True, slots=True)
class PANTargetFinding:
    decision_key: str
    code: str
    severity: str
    message: str
    target_object: str | None = None
    evidence: object = None

    def to_dict(self) -> dict:
        return {
            "decision_key": self.decision_key,
            "code": self.code,
            "severity": self.severity,
            "message": self.message,
            "target_object": self.target_object,
            "evidence": self.evidence,
        }


def _finding(decision, code, severity, message, target_object=None, evidence=None):
    return PANTargetFinding(decision.key, code, severity, message, target_object, evidence)


def interface_assignment_index(decisions):
    """Exact device interface names reserved by authoritative source decisions."""
    assignments = {}
    for item in decisions.decisions:
        if (item.source_kind == "interface" and item.target_field == "target_interface"
                and item.mode is not PANDecisionMode.UNSUPPORTED and item.value
                and (item.mode is PANDecisionMode.AUTO or item.review_state is PANDecisionReviewState.CONFIRMED)):
            assignments.setdefault(item.value, []).append(item)
    return assignments


def validate_against_target(source, decisions: PANMigrationDecisionSet, target=None, device: str | None = None):
    """Return offline mapping conflicts without changing decisions or planner options."""
    del source, target, device
    findings = []
    for name, owners in interface_assignment_index(decisions).items():
        if len({(item.source_vdom, item.source_name) for item in owners}) < 2:
            continue
        evidence = [{"source_vdom": item.source_vdom, "source_name": item.source_name,
                     "decision_key": item.key} for item in owners]
        message = f"Target interface {name!r} is assigned to " + ", ".join(
            f"{item.source_vdom} / {item.source_name}" for item in owners) + ". Choose distinct target interfaces."
        findings.extend(_finding(item, "TARGET_INTERFACE_ALREADY_ASSIGNED", "error", message, name, evidence)
                        for item in owners)
    return tuple(findings)


__all__ = ["PANTargetFinding", "validate_against_target", "interface_assignment_index"]
