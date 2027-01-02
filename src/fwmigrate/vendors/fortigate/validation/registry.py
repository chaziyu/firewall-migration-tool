"""Fixed execution order for FortiGate validation rules."""
from .cli_constraints import validate_cli_findings
from .rules.firewall import validate_policy_review
from .rules.network import validate_interface_source, validate_interface_topology, validate_fortilink
from .rules.nat import validate_nat_findings, validate_vip_backends
from .rules.references import validate_references
from .rules.services import validate_service_findings
from .rules.source import validate_source_identity
from .rules.switching import validate_managed_switches
from .rules.vpn import validate_remote_access_review, validate_vpn_topology, validate_vpn_selectors

RULES = (
    validate_cli_findings, validate_interface_source, validate_policy_review,
    validate_remote_access_review, validate_source_identity, validate_references,
    validate_interface_topology, validate_managed_switches, validate_fortilink,
    validate_vpn_topology, validate_service_findings, validate_nat_findings,
    validate_vip_backends, validate_vpn_selectors,
)


def run_rules(context):
    for rule in RULES:
        if rule.__name__ == "validate_source_identity":
            if context.extracted is not None:
                yield from rule(context.extracted)
            continue
        yield from rule(context.config, context.derived)
