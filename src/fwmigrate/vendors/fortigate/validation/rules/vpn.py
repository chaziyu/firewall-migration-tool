from __future__ import annotations

from ...model.config import FortiGateConfig
from ...derived import DerivedViews
from ..models import FindingCode, ValidationEvidence, ValidationFinding, ValidationIssue, ValidationSeverity, make_finding



def validate_remote_access_review(config: FortiGateConfig, derived: DerivedViews, issues: list[ValidationFinding]) -> None:
    for tunnel in config.vpn.ipsec_phase1:
        if tunnel.mode_cfg == "enable" or tunnel.eap == "enable" or tunnel.authusrgrp:
            issues.append(make_finding(FindingCode.VPN_REMOTE_ACCESS, ValidationIssue(
                severity=ValidationSeverity.INFO, domain="ipsec_phase1", vdom=tunnel.vdom,
                object_name=tunnel.name, field="remote_access",
                message="Migration review required for remote access. Verify authentication, client addressing and split routes on the target.",
            ), evidence=ValidationEvidence(source_scope=tunnel.source_scope, native_field='remote-access')))


def validate_vpn_topology(config: FortiGateConfig, derived: DerivedViews, issues: list[ValidationFinding]) -> None:
    for vpn in derived.topology.vpns:
        for message in vpn.issues:
            issues.append(
                make_finding(FindingCode.VPN_TOPOLOGY, ValidationIssue(
                    severity=(
                        ValidationSeverity.WARNING
                    ),
                    domain="vpn_topology",
                    vdom=vpn.vdom,
                    object_name=vpn.name,
                    field="interface",
                    message=message,
                ), evidence=ValidationEvidence(native_field='interface'))
            )


def validate_vpn_selectors(config: FortiGateConfig, derived: DerivedViews, issues: list[ValidationFinding]) -> None:
    for issue in derived.vpn.issues:
        issues.append(
            make_finding(FindingCode.VPN_SELECTOR, ValidationIssue(
                severity=(
                    ValidationSeverity.WARNING
                ),
                domain="vpn_phase2",
                vdom=issue.vdom,
                object_name=issue.phase2,
                field=issue.selector,
                message=issue.message,
            ), evidence=ValidationEvidence(upstream_code=issue.code))
        )
