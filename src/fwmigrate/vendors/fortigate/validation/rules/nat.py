from __future__ import annotations

from ...model.config import FortiGateConfig
from ...derived import DerivedViews
from ...transform.nat.models import NATDiagnosticCode
from ..models import FindingCode, ValidationEvidence, ValidationFinding, ValidationIssue, ValidationSeverity, make_finding
from ...transform.address_families import ipv4_vips


_SUPPRESSED_RUNTIME_CODES = frozenset({
    NATDiagnosticCode.RUNTIME_MULTIPLE_EGRESS,
    NATDiagnosticCode.RUNTIME_DYNAMIC_ADDRESS,
    NATDiagnosticCode.RUNTIME_NONSPECIFIC_EGRESS,
})


def validate_nat_findings(config: FortiGateConfig, derived: DerivedViews, issues: list[ValidationFinding]) -> None:
    for nat in derived.nat:
        object_name = (
            nat.policy_name
            or (
                str(nat.policy_id)
                if nat.policy_id is not None
                else None
            )
        )

        for diag in nat.diagnostics:
            # Runtime path selection is not a configuration error. Retain the
            # derived NAT diagnostic for migration planning and translation evidence.
            if nat.translation_type == "interface_address" and diag.code in _SUPPRESSED_RUNTIME_CODES:
                continue
            if diag.code is NATDiagnosticCode.POLICY_DISABLED:
                severity = ValidationSeverity.INFO
                message = "Migration consideration: source policy is disabled; keep its NAT inactive on the target."
            elif diag.code is NATDiagnosticCode.UNSUPPORTED_TRANSLATION_SETTINGS:
                severity = ValidationSeverity.WARNING
                message = "Modeling limitation: " + diag.message
            else:
                severity = ValidationSeverity.WARNING
                message = diag.message
            issues.append(
                make_finding(FindingCode.NAT, ValidationIssue(
                    severity=severity,
                    domain="nat",
                    vdom=nat.vdom,
                    object_name=object_name,
                    field="nat",
                    message=message,
                ), evidence=ValidationEvidence(
                    native_field=diag.field or 'nat',
                    upstream_code=diag.code.value,
                    source_identity=diag.evidence.source_identity if diag.evidence is not None else None,
                    resolution=diag.evidence.status.value if diag.evidence is not None else None,
                ))
            )


def validate_vip_backends(config: FortiGateConfig, derived: DerivedViews, issues: list[ValidationFinding]) -> None:
    for vip in ipv4_vips(config):
        if (vip.type or "").lower() not in {
            "load-balance",
            "server-load-balance",
        }:
            continue

        usable_backends = sum(
            bool((backend.ip or "").strip() or (backend.address or "").strip())
            for backend in vip.realservers
        )
        if usable_backends > 0:
            continue

        issues.append(
            make_finding(FindingCode.VIP_BACKEND, ValidationIssue(
                severity=ValidationSeverity.WARNING,
                domain="vip",
                vdom=vip.vdom,
                object_name=vip.name,
                field="realservers",
                message=(
                    "Load-balancing VIP has no configured real-server "
                    "backend with an IP or address."
                ),
            ), evidence=ValidationEvidence(source_scope=getattr(vip, 'source_scope', None), native_field='realservers'))
        )
