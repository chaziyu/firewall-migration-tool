from __future__ import annotations

from ...model.config import FortiGateConfig
from ...derived import DerivedViews
from ..models import FindingCode, ValidationEvidence, ValidationFinding, ValidationSeverity



def validate_policy_review(config: FortiGateConfig, derived: DerivedViews):
    for policy in config.firewall.firewall_policies:
        selectors = [key for key in ("match_vip", "match_vip_only", "ztna_status")
                     if getattr(policy, key) == "enable"]
        if selectors:
            yield ValidationFinding(FindingCode.POLICY_MATCH,
                severity=ValidationSeverity.INFO, domain="policy", vdom=policy.vdom,
                object_name=policy.name or (str(policy.policy_id) if policy.policy_id is not None else None), field="policy_match",
                message=f"Migration review required for {', '.join(key.replace('_', '-') for key in selectors)}. "
                        "Verify target rule selection before deployment.", evidence=ValidationEvidence(source_scope=getattr(policy, 'source_scope', None)))
