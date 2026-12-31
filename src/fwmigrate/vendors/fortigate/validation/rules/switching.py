from __future__ import annotations

from ...model.config import FortiGateConfig
from ...derived import DerivedViews
from ..models import FindingCode, ValidationEvidence, ValidationFinding, ValidationSeverity



def validate_managed_switches(config: FortiGateConfig, derived: DerivedViews):
    for finding in derived.managed_switch_topology.findings:
        yield ValidationFinding(FindingCode.SWITCH_TOPOLOGY,
            severity=ValidationSeverity.WARNING,
            domain="managed_switch_topology",
            vdom=finding.vdom,
            object_name=f"{finding.switch_id}/{finding.port_name}",
            field=finding.field,
            message=f"[{finding.code}] {finding.message}", evidence=ValidationEvidence(upstream_code=finding.code, native_field=finding.field))
