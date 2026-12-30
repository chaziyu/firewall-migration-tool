from __future__ import annotations

from ...model.config import FortiGateConfig
from ...derived import DerivedViews
from ..models import FindingCode, ValidationEvidence, ValidationFinding, ValidationIssue, ValidationSeverity, make_finding



def validate_managed_switches(config: FortiGateConfig, derived: DerivedViews, issues: list[ValidationFinding]) -> None:
    for finding in derived.managed_switch_topology.findings:
        issues.append(make_finding(FindingCode.SWITCH_TOPOLOGY, ValidationIssue(
            severity=ValidationSeverity.WARNING,
            domain="managed_switch_topology",
            vdom=finding.vdom,
            object_name=f"{finding.switch_id}/{finding.port_name}",
            field=finding.field,
            message=f"[{finding.code}] {finding.message}",
        ), evidence=ValidationEvidence(upstream_code=finding.code, native_field=finding.field)))
