from __future__ import annotations

from ...model.config import FortiGateConfig
from ...derived import DerivedViews
from ..models import FindingCode, ValidationEvidence, ValidationFinding, ValidationSeverity



def validate_service_findings(config: FortiGateConfig, derived: DerivedViews):
    for issue in derived.services.issues:
        yield ValidationFinding(FindingCode.SERVICE,
                severity=(
                    ValidationSeverity.WARNING
                ),
                domain="service",
                vdom=issue.vdom,
                object_name=issue.service,
                field=None,
                message=issue.message, evidence=ValidationEvidence(upstream_code=issue.code))
