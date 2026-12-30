from __future__ import annotations

from ...model.config import FortiGateConfig
from ...derived import DerivedViews
from ..models import FindingCode, ValidationEvidence, ValidationFinding, ValidationIssue, ValidationSeverity, make_finding



def validate_service_findings(config: FortiGateConfig, derived: DerivedViews, issues: list[ValidationFinding]) -> None:
    for issue in derived.services.issues:
        issues.append(
            make_finding(FindingCode.SERVICE, ValidationIssue(
                severity=(
                    ValidationSeverity.WARNING
                ),
                domain="service",
                vdom=issue.vdom,
                object_name=issue.service,
                field=None,
                message=issue.message,
            ), evidence=ValidationEvidence(upstream_code=issue.code))
        )
