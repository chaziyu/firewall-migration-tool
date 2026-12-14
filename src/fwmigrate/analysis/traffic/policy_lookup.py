"""Read-only 5-tuple Policy Match Simulator contracts and vendor dispatch."""

from __future__ import annotations

from typing import Any

from fwmigrate.vendors.cisco_asa.policy_lookup import evaluate_cisco_asa_policy_lookup
from fwmigrate.vendors.fortigate.policy_lookup import evaluate_fortigate_policy_lookup
from fwmigrate.vendors.palo_alto.policy_lookup import evaluate_paloalto_policy_lookup

from .policy_shared import (
    WELL_KNOWN_SERVICES,
    collect_group_names,
    expand_service_specs,
    ip_matches_literal,
    parse_port_specs,
    parse_query_ip,
    parse_query_specs,
    service_tokens_match,
    specs_overlap,
    strip_port,
)

_ip_matches_literal = ip_matches_literal


def evaluate_policy_lookup(vendor: str, config: Any, **kwargs: Any) -> dict[str, Any]:
    """Dispatch 5-tuple policy lookup simulation to the vendor-native evaluator."""
    normalized = (vendor or "").strip().lower()
    if normalized == "fortigate":
        return evaluate_fortigate_policy_lookup(config, **kwargs)
    if normalized == "palo_alto":
        return evaluate_paloalto_policy_lookup(config, **kwargs)
    if normalized == "cisco_asa":
        return evaluate_cisco_asa_policy_lookup(config, **kwargs)
    raise ValueError(f"Unsupported policy lookup vendor: {vendor}")


__all__ = [
    "WELL_KNOWN_SERVICES",
    "_ip_matches_literal",
    "collect_group_names",
    "evaluate_cisco_asa_policy_lookup",
    "evaluate_fortigate_policy_lookup",
    "evaluate_paloalto_policy_lookup",
    "evaluate_policy_lookup",
    "expand_service_specs",
    "ip_matches_literal",
    "parse_port_specs",
    "parse_query_ip",
    "parse_query_specs",
    "service_tokens_match",
    "specs_overlap",
    "strip_port",
]
