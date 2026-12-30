"""Fixed execution order for FortiGate validation rules."""
from dataclasses import dataclass
from collections.abc import Callable

from ..derived import DerivedViews
from ..model.config import FortiGateConfig
from .context import ValidationContext
from .models import ValidationFinding
from .cli_constraints import validate_cli_findings
from .rules.firewall import validate_policy_review
from .rules.network import validate_interface_source, validate_interface_topology, validate_fortilink
from .rules.nat import validate_nat_findings, validate_vip_backends
from .rules.references import validate_references
from .rules.services import validate_service_findings
from .rules.source import validate_source_identity
from .rules.switching import validate_managed_switches
from .rules.vpn import validate_remote_access_review, validate_vpn_topology, validate_vpn_selectors


def _cli(config: FortiGateConfig, derived: DerivedViews, issues: list[ValidationFinding]) -> None:
    issues.extend(validate_cli_findings(config, source_version=derived.topology.fortios_version))


@dataclass(frozen=True, slots=True)
class RuleSpec:
    name: str
    run: Callable[[FortiGateConfig, DerivedViews, list[ValidationFinding]], None]


RULES = (
    RuleSpec('cli', _cli), RuleSpec('interface_source', validate_interface_source),
    RuleSpec('policy', validate_policy_review), RuleSpec('remote_access', validate_remote_access_review),
    RuleSpec('source', validate_source_identity), RuleSpec('references', validate_references),
    RuleSpec('interface_topology', validate_interface_topology), RuleSpec('switching', validate_managed_switches),
    RuleSpec('fortilink', validate_fortilink), RuleSpec('vpn_topology', validate_vpn_topology),
    RuleSpec('services', validate_service_findings), RuleSpec('nat', validate_nat_findings),
    RuleSpec('vip', validate_vip_backends), RuleSpec('vpn_selectors', validate_vpn_selectors),
)


def run_rules(context: ValidationContext) -> list[ValidationFinding]:
    findings: list[ValidationFinding] = []
    for rule in RULES:
        rule.run(context.config, context.derived, findings)
    return findings
